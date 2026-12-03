//! gRPC services served to magic-dnsd agents: `SyncService` and `NodeService` (docs/07 §5, docs/16 B2–B4).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use magic_dns_proto::v1::node_service_server::NodeService;
use magic_dns_proto::v1::sync_service_server::SyncService;
use magic_dns_proto::v1::{
    BlocklistChunk, CheckStateRequest, CheckStateResponse, FilterBundleResponse,
    ForwardUpdateRequest, ForwardUpdateResponse, GetFilterBundleRequest, GetNodeConfigRequest,
    GetTlsCertificateRequest, HeartbeatRequest, HeartbeatResponse, NodeConfig, RegisterNodeRequest,
    RegisterNodeResponse, RenewCertificateRequest, RenewCertificateResponse,
    StreamBlocklistRequest, StreamZoneDeltasRequest, StreamZoneSnapshotRequest, SyncAction,
    TlsCertificateResponse, ZoneDelta, ZoneSnapshot, ZoneState,
};
use serde::{Deserialize, Serialize};
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::control_plane::{ControlPlane, CpError};
use crate::db::{self, Db, on_db};
use crate::security;
use crate::snapshot;
use crate::tls::{CertResponse, node_id};

/// Catch-up by deltas only within this many revisions (docs/03 §4.1); beyond it, snapshot.
pub const MAX_DELTA_REVISIONS: i64 = 50;

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// An authorized caller: a registered, non-isolated node and its cluster.
#[derive(Debug, Clone)]
pub struct NodeAuth {
    pub id: String,
    pub cluster: Option<String>,
}

/// `node_id` -> (cluster when allowed, `None` when refused; checked at).
type NodeCache = HashMap<String, (Option<Option<String>>, Instant)>;

/// `gw_v1_zone_snapshot` row as `StreamZoneSnapshot` reads it.
type SnapshotRow = (String, String, String, i64, Option<serde_json::Value>);

#[derive(Debug, Clone)]
pub struct Gateway {
    pub db: Db,
    pub cp: ControlPlane,
    /// Avoids a database round trip per RPC.
    pub nodes: Arc<Mutex<NodeCache>>,
    /// Shared key-encryption key (docs/12 §1); `None` disables DNSSEC/TSIG/TLS material.
    pub kek: Option<Arc<crate::secrets::Kek>>,
    /// DNSSEC keys in an HSM (decisão 8-5).
    pub hsm: Option<Arc<crate::pkcs11::Hsm>>,
    /// Query log storage (docs/11 §9).
    pub sink: Arc<dyn crate::telemetry::QueryLogSink>,
    /// Signed snapshots per (zone, serial): identical signatures on every node.
    pub signed: Arc<security::SignedCache>,
}

/// How long a node's authorization is cached; isolation takes effect within this window.
const NODE_CACHE_TTL: Duration = Duration::from_secs(15);

/// `(status, cluster_id)` of a node in `gw_v1_nodes`.
///
/// # Errors
/// Database errors.
pub async fn node_status(
    db: &Db,
    node: &str,
) -> Result<Option<(String, Option<String>)>, sqlx::Error> {
    let sql = db.sql("SELECT status, cluster_id FROM gw_v1_nodes WHERE node_id = $1");
    Ok(on_db!(db, pool => {
        match sqlx::query(&sql).bind(node).fetch_optional(pool).await? {
            Some(r) => Some((db::text(&r, 0)?.unwrap_or_default(), db::text(&r, 1)?)),
            None => None,
        }
    }))
}

/// Zone → clusters it is bound to (`gw_v1_zone_clusters`); a zone without rows goes to every cluster.
///
/// # Errors
/// Database errors (a Control Plane without the view yet = no restriction).
pub async fn zone_clusters(db: &Db) -> Result<HashMap<String, Vec<String>>, sqlx::Error> {
    let rows: Result<Vec<(String, String)>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query("SELECT zone_id, cluster_id FROM gw_v1_zone_clusters")
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    Ok((
                        db::text(r, 0)?.unwrap_or_default(),
                        db::text(r, 1)?.unwrap_or_default(),
                    ))
                })
                .collect(),
            Err(e) => Err(e),
        }
    });
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    match rows {
        Ok(rows) => {
            for (zone, cluster) in rows {
                map.entry(zone).or_default().push(cluster);
            }
            Ok(map)
        }
        Err(e) if db::missing_relation(&e) => Ok(map),
        Err(e) => Err(e),
    }
}

/// Q10: a zone is served to a node when it has no cluster binding or is bound to the node's cluster.
#[must_use]
pub fn visible(bindings: &HashMap<String, Vec<String>>, zone: &str, cluster: Option<&str>) -> bool {
    bindings
        .get(zone)
        .is_none_or(|clusters| cluster.is_some_and(|c| clusters.iter().any(|z| z == c)))
}

impl Gateway {
    /// Caller, only if it is a registered, non-isolated node. Any other certificate signed by the CA (the
    /// gateway's or the NATS server's own) is rejected for data RPCs.
    pub(crate) async fn authorize<T>(&self, request: &Request<T>) -> Result<NodeAuth, Status> {
        let node = node_id(request)?;
        let cached = self.nodes.lock().ok().and_then(|c| c.get(&node).cloned());
        let allowed = match cached {
            Some((allowed, at)) if at.elapsed() < NODE_CACHE_TTL => allowed,
            _ => {
                let allowed = node_status(&self.db, &node)
                    .await
                    .map_err(internal)?
                    .filter(|(status, _)| status != "isolated")
                    .map(|(_, cluster)| cluster);
                if let Ok(mut cache) = self.nodes.lock() {
                    cache.insert(node.clone(), (allowed.clone(), Instant::now()));
                }
                allowed
            }
        };
        match allowed {
            Some(cluster) => Ok(NodeAuth { id: node, cluster }),
            None => Err(Status::permission_denied("node unknown or isolated")),
        }
    }

    async fn ensure_visible(&self, node: &NodeAuth, zone: &str) -> Result<(), Status> {
        let bindings = zone_clusters(&self.db).await.map_err(internal)?;
        if visible(&bindings, zone, node.cluster.as_deref()) {
            Ok(())
        } else {
            Err(Status::permission_denied(
                "zone is not bound to this node's cluster",
            ))
        }
    }
}

pub fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "database error");
    Status::internal("database unavailable")
}

/// Revision of the node's `NodeConfig` (0 = none, or a Control Plane without the view).
async fn node_config(db: &Db, node: &str) -> Result<Option<(u64, serde_json::Value)>, sqlx::Error> {
    let sql = db.sql("SELECT revision, config FROM gw_v1_node_config WHERE node_id = $1");
    let row: Result<Option<(i64, Option<serde_json::Value>)>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(node).fetch_optional(pool).await {
            Ok(row) => row
                .map(|r| -> Result<_, sqlx::Error> {
                    Ok((db::int(&r, 0)?.unwrap_or_default(), db::json(&r, 1)?))
                })
                .transpose(),
            Err(e) => Err(e),
        }
    });
    match row {
        Ok(row) => Ok(row.map(|(rev, cfg)| {
            (
                u64::try_from(rev).unwrap_or_default(),
                cfg.unwrap_or_default(),
            )
        })),
        Err(e) if db::missing_relation(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

#[tonic::async_trait]
impl SyncService for Gateway {
    async fn check_state(
        &self,
        request: Request<CheckStateRequest>,
    ) -> Result<Response<CheckStateResponse>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let db = &self.db;
        let bindings = zone_clusters(db).await.map_err(internal)?;
        // (serial, signed): signed zones only ever sync by snapshot (docs/12 §2.2).
        let sql = db.pick(
            "SELECT zone_id, serial, coalesce((snapshot->'dnssec'->>'enabled')::boolean, false) FROM gw_v1_zone_snapshot",
            "SELECT zone_id, serial, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(snapshot, '$.dnssec.enabled')) = 'true', 0) FROM gw_v1_zone_snapshot",
            "SELECT zone_id, serial, COALESCE(json_extract(snapshot, '$.dnssec.enabled'), 0) FROM gw_v1_zone_snapshot",
        );
        let rows: Vec<(String, i64, i64)> = on_db!(db, pool => {
            sqlx::query(sql)
                .fetch_all(pool)
                .await
                .map_err(internal)?
                .iter()
                .map(|r| {
                    Ok((
                        db::text(r, 0)?.unwrap_or_default(),
                        db::int(r, 1)?.unwrap_or_default(),
                        db::int(r, 2)?.unwrap_or_default(),
                    ))
                })
                .collect::<Result<_, sqlx::Error>>()
                .map_err(internal)?
        });
        // Zones bound to other clusters are not "current" for this node: it deletes them (Q10).
        let current: HashMap<String, (u64, bool)> = rows
            .into_iter()
            .filter(|(id, _, _)| visible(&bindings, id, node.cluster.as_deref()))
            .map(|(id, serial, signed)| {
                (id, (u64::try_from(serial).unwrap_or_default(), signed != 0))
            })
            .collect();
        let local: HashMap<&str, u64> = req
            .zones
            .iter()
            .map(|z| (z.zone_id.as_str(), z.serial))
            .collect();
        // Per lagging, unsigned zone: is the local serial still in the history, and how many are newer?
        let window = db.sql(
            "SELECT COUNT(*), COUNT(CASE WHEN serial = $1 THEN 1 END) FROM gw_v1_zone_revisions WHERE zone_id = $2 AND serial >= $3",
        );
        let mut zones: Vec<ZoneState> = Vec::with_capacity(current.len());
        for (id, &(serial, signed)) in &current {
            let action = match local.get(id.as_str()) {
                Some(&s) if s == serial => SyncAction::UpToDate,
                Some(&s) if !signed => {
                    let from = i64::try_from(s).unwrap_or(-1);
                    let (newer, has_local): (i64, i64) = on_db!(db, pool => {
                        let r = sqlx::query(&window)
                            .bind(from)
                            .bind(id)
                            .bind(from)
                            .fetch_one(pool)
                            .await
                            .map_err(internal)?;
                        (
                            db::int(&r, 0).map_err(internal)?.unwrap_or_default(),
                            db::int(&r, 1).map_err(internal)?.unwrap_or_default(),
                        )
                    });
                    if has_local > 0 && newer - 1 <= MAX_DELTA_REVISIONS {
                        SyncAction::Deltas
                    } else {
                        SyncAction::Snapshot
                    }
                }
                _ => SyncAction::Snapshot,
            };
            zones.push(ZoneState {
                zone_id: id.clone(),
                current_serial: serial,
                action: action.into(),
            });
        }
        zones.extend(
            local
                .keys()
                .filter(|id| !current.contains_key(**id))
                .map(|id| ZoneState {
                    zone_id: (*id).to_owned(),
                    current_serial: 0,
                    action: SyncAction::Delete.into(),
                }),
        );
        let filter_revision = filter_revision(db).await;
        let config_revision = node_config(db, &node.id)
            .await
            .map_err(internal)?
            .map_or(0, |(rev, _)| rev);
        tracing::debug!(node = %node.id, zones = zones.len(), filter_revision, config_revision, "check_state");
        Ok(Response::new(CheckStateResponse {
            zones,
            filter_revision,
            views: views(db).await.map_err(internal)?,
            config_revision,
        }))
    }

    type StreamZoneSnapshotStream = BoxStream<ZoneSnapshot>;

    async fn stream_zone_snapshot(
        &self,
        request: Request<StreamZoneSnapshotRequest>,
    ) -> Result<Response<Self::StreamZoneSnapshotStream>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let db = &self.db;
        let bindings = zone_clusters(db).await.map_err(internal)?;
        if let Some(hidden) = req
            .zone_ids
            .iter()
            .find(|z| !visible(&bindings, z, node.cluster.as_deref()))
        {
            tracing::warn!(node = %node.id, zone_id = %hidden, "snapshot of a zone bound to another cluster refused");
            return Err(Status::permission_denied(
                "zone is not bound to this node's cluster",
            ));
        }
        let mut sql =
            "SELECT zone_id, view_id, zone_name, serial, snapshot FROM gw_v1_zone_snapshot"
                .to_owned();
        if !req.zone_ids.is_empty() {
            sql = format!(
                "{sql} WHERE zone_id IN ({})",
                db::in_list(1, req.zone_ids.len())
            );
        }
        let sql = db.sql(&sql).into_owned();
        let rows: Vec<SnapshotRow> = on_db!(db, pool => {
            let mut q = sqlx::query(&sql);
            for id in &req.zone_ids {
                q = q.bind(id);
            }
            q.fetch_all(pool)
                .await
                .map_err(internal)?
                .iter()
                .map(|r| {
                    Ok((
                        db::text(r, 0)?.unwrap_or_default(),
                        db::text(r, 1)?.unwrap_or_default(),
                        db::text(r, 2)?.unwrap_or_default(),
                        db::int(r, 3)?.unwrap_or_default(),
                        db::json(r, 4)?,
                    ))
                })
                .collect::<Result<_, sqlx::Error>>()
                .map_err(internal)?
        });
        let rows: Vec<SnapshotRow> = rows
            .into_iter()
            .filter(|r| visible(&bindings, &r.0, node.cluster.as_deref()))
            .collect();
        tracing::info!(node = %node.id, zones = rows.len(), "stream_zone_snapshot");

        // A row that breaks the contract (or cannot be signed) is logged and skipped: other zones still sync.
        // shortcut: rows are materialized (and signed) before streaming; switch to a cursor past ~10k zones.
        let mut items: Vec<Result<ZoneSnapshot, Status>> = Vec::with_capacity(rows.len());
        for (zone_id, view_id, name, serial, json) in rows {
            let (mut snap, json) = match snapshot::to_proto(
                zone_id.clone(),
                view_id,
                name,
                serial,
                json.unwrap_or_default(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(%zone_id, error = %e, "snapshot contract mismatch");
                    continue;
                }
            };
            if let Err(e) = security::finish_snapshot(
                db,
                self.kek.as_deref(),
                self.hsm.as_deref(),
                &self.signed,
                &mut snap,
                &json,
            )
            .await
            {
                tracing::error!(%zone_id, error = %e, "zone not served: signing/TSIG failed");
                continue;
            }
            items.push(Ok(snap));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }

    type StreamZoneDeltasStream = BoxStream<ZoneDelta>;

    async fn stream_zone_deltas(
        &self,
        request: Request<StreamZoneDeltasRequest>,
    ) -> Result<Response<Self::StreamZoneDeltasStream>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        self.ensure_visible(&node, &req.zone_id).await?;
        let from =
            i64::try_from(req.from_serial).map_err(|_| Status::invalid_argument("serial"))?;
        let db = &self.db;
        // LIMIT = MAX_DELTA_REVISIONS + 2: one more than the window tells "too far behind".
        let sql = db.sql(
            "SELECT zone_name, serial, snapshot FROM gw_v1_zone_revisions \
             WHERE zone_id = $1 AND serial >= $2 ORDER BY serial LIMIT 52",
        );
        let rows = revisions(db, &sql, &req.zone_id, from)
            .await
            .map_err(internal)?;
        let first_serial = rows.first().map(|r| r.1);
        if first_serial != Some(from)
            || i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_DELTA_REVISIONS + 1
        {
            return Err(Status::failed_precondition(
                "serial outside the delta window; request a snapshot",
            ));
        }
        let update = security::update_config(db, self.kek.as_deref(), &req.zone_id)
            .await
            .map_err(internal)?;
        let mut deltas = Vec::with_capacity(rows.len().saturating_sub(1));
        for pair in rows.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            let mut d = snapshot::delta(
                &req.zone_id,
                &b.0,
                u64::try_from(a.1).unwrap_or_default(),
                Some(a.2.clone()),
                u64::try_from(b.1).unwrap_or_default(),
                b.2.clone(),
            )
            .map_err(|e| Status::data_loss(format!("revision contract mismatch: {e}")))?;
            d.tsig = delta_tsig(db, self.kek.as_deref(), &b.2)
                .await
                .map_err(internal)?;
            d.update = Some(update.clone());
            deltas.push(Ok(d));
        }
        tracing::info!(node = %node.id, zone_id = %req.zone_id, deltas = deltas.len(), "stream_zone_deltas");
        Ok(Response::new(Box::pin(tokio_stream::iter(deltas))))
    }

    async fn get_filter_bundle(
        &self,
        request: Request<GetFilterBundleRequest>,
    ) -> Result<Response<FilterBundleResponse>, Status> {
        let node = self.authorize(&request).await?;
        let db = &self.db;
        let row: Option<(i64, Option<serde_json::Value>)> = on_db!(db, pool => {
            match sqlx::query("SELECT revision, bundle FROM gw_v1_filter_bundle ORDER BY revision DESC LIMIT 1")
                .fetch_optional(pool)
                .await
                .map_err(internal)?
            {
                Some(r) => Some((
                    db::int(&r, 0).map_err(internal)?.unwrap_or_default(),
                    db::json(&r, 1).map_err(internal)?,
                )),
                None => None,
            }
        });
        let (revision, bundle) =
            row.ok_or_else(|| Status::not_found("no filter bundle published yet"))?;
        let revision = u64::try_from(revision).unwrap_or_default();
        tracing::info!(node = %node.id, revision, "get_filter_bundle");
        Ok(Response::new(FilterBundleResponse {
            revision,
            bundle_json: bundle.unwrap_or_default().to_string(),
        }))
    }

    type StreamBlocklistStream = BoxStream<BlocklistChunk>;

    async fn stream_blocklist(
        &self,
        request: Request<StreamBlocklistRequest>,
    ) -> Result<Response<Self::StreamBlocklistStream>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let db = &self.db;
        let sql = db.sql("SELECT sha256, content FROM gw_v1_blocklists WHERE id = $1");
        let row: Option<(String, String)> = on_db!(db, pool => {
            match sqlx::query(&sql)
                .bind(&req.blocklist_id)
                .fetch_optional(pool)
                .await
                .map_err(internal)?
            {
                Some(r) => Some((
                    db::text(&r, 0).map_err(internal)?.unwrap_or_default(),
                    db::text(&r, 1).map_err(internal)?.unwrap_or_default(),
                )),
                None => None,
            }
        });
        let (sha256, content) = row.ok_or_else(|| Status::not_found("blocklist not published"))?;
        let sha256 = sha256.trim().to_owned();
        let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
        tracing::info!(node = %node.id, blocklist = %req.blocklist_id, entries = lines.len(), "stream_blocklist");
        // shortcut: the whole list is materialized (≈ 2× its size); stream from a cursor past ~10M entries.
        let chunks: Vec<Result<BlocklistChunk, Status>> = lines
            .chunks(BLOCKLIST_CHUNK)
            .map(|c| {
                Ok(BlocklistChunk {
                    sha256: sha256.clone(),
                    lines: c.iter().map(|l| (*l).to_owned()).collect(),
                })
            })
            .collect();
        // An empty list still tells the node its checksum.
        let chunks = if chunks.is_empty() {
            vec![Ok(BlocklistChunk {
                sha256,
                lines: Vec::new(),
            })]
        } else {
            chunks
        };
        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }

    async fn get_node_config(
        &self,
        request: Request<GetNodeConfigRequest>,
    ) -> Result<Response<NodeConfig>, Status> {
        // Always the caller's own configuration, whatever `node_id` says.
        let node = self.authorize(&request).await?;
        let config = node_config(&self.db, &node.id)
            .await
            .map_err(internal)?
            .map_or_else(NodeConfig::default, |(rev, cfg)| {
                crate::node_config::from_json(rev, &cfg)
            });
        tracing::info!(node = %node.id, revision = config.revision, "get_node_config");
        Ok(Response::new(config))
    }

    async fn forward_update(
        &self,
        request: Request<ForwardUpdateRequest>,
    ) -> Result<Response<ForwardUpdateResponse>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        self.ensure_visible(&node, &req.zone_id).await?;
        let body = update_body(&node.id, &req);
        let answer: Result<ForwardUpdateAnswer, CpError> = self
            .cp
            .post_within(
                &format!("/internal/v1/zones/{}/update", req.zone_id),
                &body,
                UPDATE_TIMEOUT,
            )
            .await;
        // No retry: the client retries the UPDATE (RFC 2136 §7.1); a failure is SERVFAIL.
        let response = match answer {
            Ok(a) => ForwardUpdateResponse {
                rcode: a.rcode,
                serial: a.serial.unwrap_or_default(),
                message: a.message.unwrap_or_default(),
            },
            Err(e) => {
                tracing::warn!(node = %node.id, zone_id = %req.zone_id, error = %e, "forwarded UPDATE failed");
                ForwardUpdateResponse {
                    rcode: "SERVFAIL".into(),
                    serial: 0,
                    message: e.to_string().chars().take(200).collect(),
                }
            }
        };
        tracing::info!(node = %node.id, zone_id = %req.zone_id, rcode = %response.rcode, serial = response.serial, "forward_update");
        Ok(Response::new(response))
    }
}

/// Deadline of the Control Plane for a forwarded UPDATE (docs/16 B4).
const UPDATE_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Deserialize)]
struct ForwardUpdateAnswer {
    rcode: String,
    #[serde(default)]
    serial: Option<u64>,
    #[serde(default)]
    message: Option<String>,
}

/// Enum names without the `KIND_` prefix, lowercase (docs/16 §2.7).
fn kind_name(name: &str) -> String {
    name.trim_start_matches("KIND_").to_ascii_lowercase()
}

/// `POST /internal/v1/zones/{zone_id}/update` body (docs/16 §2.7).
fn update_body(node: &str, req: &ForwardUpdateRequest) -> serde_json::Value {
    let client_ip = match req.client_ip.len() {
        4 => <[u8; 4]>::try_from(req.client_ip.as_slice())
            .map(|b| std::net::IpAddr::from(b).to_string())
            .ok(),
        16 => <[u8; 16]>::try_from(req.client_ip.as_slice())
            .map(|b| std::net::IpAddr::from(b).to_canonical().to_string())
            .ok(),
        _ => None,
    };
    serde_json::json!({
        "node_id": node,
        "key_name": req.key_name,
        "client_ip": client_ip,
        "prerequisites": req.prerequisites.iter().map(|p| serde_json::json!({
            "kind": kind_name(p.kind().as_str_name()),
            "name": p.name,
            "type": p.r#type,
            "contents": p.contents,
        })).collect::<Vec<_>>(),
        "ops": req.ops.iter().map(|o| serde_json::json!({
            "kind": kind_name(o.kind().as_str_name()),
            "record": o.record.as_ref().map(|r| serde_json::json!({
                "name": r.name,
                "type": r.r#type,
                "content": r.content,
                "ttl": r.ttl,
                "priority": r.priority,
            })),
        })).collect::<Vec<_>>(),
    })
}

/// `(zone_name, serial, snapshot)` rows of `gw_v1_zone_revisions` for `sql` bound to `(zone_id, serial)`.
///
/// # Errors
/// Database errors.
pub async fn revisions(
    db: &Db,
    sql: &str,
    zone_id: &str,
    serial: i64,
) -> Result<Vec<(String, i64, serde_json::Value)>, sqlx::Error> {
    Ok(on_db!(db, pool => {
        sqlx::query(sql)
            .bind(zone_id)
            .bind(serial)
            .fetch_all(pool)
            .await?
            .iter()
            .map(|r| {
                Ok((
                    db::text(r, 0)?.unwrap_or_default(),
                    db::int(r, 1)?.unwrap_or_default(),
                    db::json(r, 2)?.unwrap_or_default(),
                ))
            })
            .collect::<Result<_, sqlx::Error>>()?
    }))
}

/// Lines per `BlocklistChunk` (docs/10 §4).
const BLOCKLIST_CHUNK: usize = 50_000;

/// Split-horizon views (docs/14 §1); empty only when the contract view does not exist (Control Plane older
/// than Onda 10). Any other error fails `CheckState`: an empty list would put every zone in the default view.
async fn views(db: &Db) -> Result<Vec<magic_dns_proto::v1::ViewDef>, sqlx::Error> {
    let sql = db.pick(
        "SELECT view_id, name, to_json(coalesce(match_cidrs, '{}'::text[])), priority, isolated FROM gw_v1_views",
        "SELECT view_id, name, match_cidrs, priority, isolated FROM gw_v1_views",
        "SELECT view_id, name, match_cidrs, priority, isolated FROM gw_v1_views",
    );
    let rows: Result<Vec<magic_dns_proto::v1::ViewDef>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(sql).fetch_all(pool).await {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    Ok(magic_dns_proto::v1::ViewDef {
                        view_id: db::text(r, 0)?.unwrap_or_default(),
                        name: db::text(r, 1)?.unwrap_or_default(),
                        cidrs: db::json(r, 2)?
                            .and_then(|v| serde_json::from_value(v).ok())
                            .unwrap_or_default(),
                        priority: i32::try_from(db::int(r, 3)?.unwrap_or_default())
                            .unwrap_or_default(),
                        isolated: db::int(r, 4)?.unwrap_or_default() != 0,
                    })
                })
                .collect(),
            Err(e) => Err(e),
        }
    });
    match rows {
        Err(e) if db::missing_relation(&e) => Ok(Vec::new()),
        other => other,
    }
}

/// Current filter bundle revision; 0 when none is published (or the views are not there yet).
async fn filter_revision(db: &Db) -> u64 {
    let rev: Result<Option<i64>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query("SELECT max(revision) FROM gw_v1_filter_bundle")
            .fetch_one(pool)
            .await
        {
            Ok(r) => db::int(&r, 0),
            Err(e) => Err(e),
        }
    });
    match rev {
        Ok(r) => r.and_then(|r| u64::try_from(r).ok()).unwrap_or(0),
        Err(e) => {
            tracing::warn!(error = %e, "filter bundle view unavailable");
            0
        }
    }
}

#[derive(Debug, Serialize)]
struct RegisterBody<'a> {
    token: &'a str,
    name: &'a str,
    csr_pem: &'a str,
    version: &'a str,
}

#[derive(Debug, Deserialize)]
struct RegisterAnswer {
    node_id: String,
    cluster_id: Option<String>,
    certificate_pem: String,
    ca_pem: String,
}

#[derive(Debug, Deserialize)]
struct HeartbeatAnswer {
    status: String,
    cluster_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct RenewBody<'a> {
    csr_pem: &'a str,
}

/// `POST /internal/v1/nodes/{id}/heartbeat` body (docs/07 §1 + docs/16 §2.7): the Onda 12 fields are
/// optional and only sent by nodes that have them.
fn heartbeat_body(req: &HeartbeatRequest) -> serde_json::Value {
    let mut body = serde_json::json!({
        "version": req.version,
        "uptime_seconds": req.uptime_seconds,
        "zones": req.zones.iter().map(|z| serde_json::json!({"zone_id": z.zone_id, "serial": z.serial})).collect::<Vec<_>>(),
    });
    let Some(obj) = body.as_object_mut() else {
        return body;
    };
    if let Some(c) = &req.cache {
        obj.insert(
            "cache".into(),
            serde_json::json!({"recursion_enabled": c.recursion_enabled, "entries": c.entries, "hits": c.hits, "misses": c.misses}),
        );
    }
    if let Some(m) = &req.metrics {
        obj.insert(
            "metrics".into(),
            serde_json::json!({
                "cpu_percent": m.cpu_percent, "rss_bytes": m.rss_bytes, "open_sockets": m.open_sockets,
                "qps": m.qps, "qps_ipv4": m.qps_ipv4, "qps_ipv6": m.qps_ipv6,
                "latency_p50_us": m.latency_p50_us, "latency_p99_us": m.latency_p99_us,
                "drop_percent": m.drop_percent, "io_backend": m.io_backend, "cache_capacity": m.cache_capacity,
                "blocked_percent": m.blocked_percent, "rrl_limited": m.rrl_limited,
                "dnssec_bogus": m.dnssec_bogus, "refused": m.refused, "uptime_secs": m.uptime_secs,
                "upstreams": m.upstreams.iter().take(32)
                    .map(|u| serde_json::json!({"target": u.target, "protocol": u.protocol, "rtt_us": u.rtt_us, "healthy": u.healthy}))
                    .collect::<Vec<_>>(),
            }),
        );
        obj.insert(
            "alerts".into(),
            req.alerts
                .iter()
                .map(|a| serde_json::json!({"kind": a.kind, "severity": a.severity, "subject": a.subject, "message": a.message, "since_unix": a.since_unix}))
                .collect(),
        );
        obj.insert("config_revision".into(), req.config_revision.into());
        obj.insert("filter_revision".into(), req.filter_revision.into());
        obj.insert(
            "filter_warnings".into(),
            req.filter_warnings.iter().take(20).cloned().collect(),
        );
    }
    body
}

#[tonic::async_trait]
impl NodeService for Gateway {
    async fn get_tls_certificate(
        &self,
        request: Request<GetTlsCertificateRequest>,
    ) -> Result<Response<TlsCertificateResponse>, Status> {
        let node = self.authorize(&request).await?;
        let cert_id = Some(request.get_ref().cert_id.as_str()).filter(|id| !id.is_empty());
        let found = security::tls_certificate(
            &self.db,
            self.kek.as_deref(),
            node.cluster.as_deref(),
            cert_id,
        )
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("no TLS certificate for this node's cluster"))?;
        Ok(Response::new(TlsCertificateResponse {
            cert_pem: found.0,
            key_pem: found.1,
            not_after_unix: found.2,
        }))
    }

    async fn register_node(
        &self,
        request: Request<RegisterNodeRequest>,
    ) -> Result<Response<RegisterNodeResponse>, Status> {
        let req = request.into_inner();
        let body = RegisterBody {
            token: &req.token,
            name: &req.name,
            csr_pem: &req.csr_pem,
            version: &req.version,
        };
        let answer: RegisterAnswer = self
            .cp
            .post("/internal/v1/nodes/register", &body)
            .await
            .map_err(CpError::into_status)?;
        tracing::info!(node_id = %answer.node_id, name = %req.name, "node registered");
        Ok(Response::new(RegisterNodeResponse {
            node_id: answer.node_id,
            cluster_id: answer.cluster_id.unwrap_or_default(),
            certificate_pem: answer.certificate_pem,
            ca_pem: answer.ca_pem,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let node = node_id(&request)?;
        let body = heartbeat_body(request.get_ref());
        let answer: HeartbeatAnswer = self
            .cp
            .post(&format!("/internal/v1/nodes/{node}/heartbeat"), &body)
            .await
            .map_err(CpError::into_status)?;
        Ok(Response::new(HeartbeatResponse {
            status: answer.status,
            cluster_id: answer.cluster_id.unwrap_or_default(),
        }))
    }

    async fn renew_certificate(
        &self,
        request: Request<RenewCertificateRequest>,
    ) -> Result<Response<RenewCertificateResponse>, Status> {
        let node = node_id(&request)?;
        let req = request.into_inner();
        let answer: CertResponse = self
            .cp
            .post(
                &format!("/internal/v1/nodes/{node}/renew"),
                &RenewBody {
                    csr_pem: &req.csr_pem,
                },
            )
            .await
            .map_err(CpError::into_status)?;
        tracing::info!(%node, "node certificate renewed");
        Ok(Response::new(RenewCertificateResponse {
            certificate_pem: answer.certificate_pem,
            ca_pem: answer.ca_pem,
        }))
    }
}

/// TSIG key a delta must carry (same rules as snapshots), so applying it keeps the node's secret.
///
/// # Errors
/// Database or decryption errors.
pub async fn delta_tsig(
    db: &Db,
    kek: Option<&crate::secrets::Kek>,
    snapshot: &serde_json::Value,
) -> anyhow::Result<Option<magic_dns_proto::v1::TsigKey>> {
    let parsed: snapshot::SnapshotJson = serde_json::from_value(snapshot.clone())?;
    match parsed.tsig_name() {
        Some(name) => security::tsig(db, kek, name).await,
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use magic_dns_proto::v1::{
        Record, UpdateOp, UpdatePrerequisite, update_op, update_prerequisite,
    };

    #[test]
    fn zone_visibility_follows_cluster_bindings() {
        let bindings = HashMap::from([("restricted".to_owned(), vec!["B".to_owned()])]);
        assert!(visible(&bindings, "free", None));
        assert!(visible(&bindings, "free", Some("A")));
        assert!(visible(&bindings, "restricted", Some("B")));
        assert!(!visible(&bindings, "restricted", Some("A")));
        assert!(
            !visible(&bindings, "restricted", None),
            "no cluster sees only 'all' zones"
        );
    }

    #[test]
    fn forwarded_update_body_matches_the_contract() {
        let req = ForwardUpdateRequest {
            node_id: "ignored".into(),
            zone_id: "Z".into(),
            key_name: "ddns.".into(),
            client_ip: vec![192, 0, 2, 9],
            prerequisites: vec![UpdatePrerequisite {
                kind: update_prerequisite::Kind::RrsetExistsValue.into(),
                name: "a.corp.test.".into(),
                r#type: "A".into(),
                contents: vec!["192.0.2.1".into()],
            }],
            ops: vec![UpdateOp {
                kind: update_op::Kind::DeleteRrset.into(),
                record: Some(Record {
                    name: "a.corp.test.".into(),
                    r#type: "A".into(),
                    ttl: 300,
                    ..Record::default()
                }),
            }],
        };
        let body = update_body("01NODE", &req);
        assert_eq!(body["node_id"], "01NODE");
        assert_eq!(body["client_ip"], "192.0.2.9");
        assert_eq!(body["prerequisites"][0]["kind"], "rrset_exists_value");
        assert_eq!(body["ops"][0]["kind"], "delete_rrset");
        assert_eq!(body["ops"][0]["record"]["type"], "A");
    }
}
