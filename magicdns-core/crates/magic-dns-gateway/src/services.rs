//! gRPC services served to magic-dnsd agents: `SyncService` and `NodeService` (docs/07 §5).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use deadpool_postgres::Pool;
use magic_dns_proto::v1::node_service_server::NodeService;
use magic_dns_proto::v1::sync_service_server::SyncService;
use magic_dns_proto::v1::{
    BlocklistChunk, CheckStateRequest, CheckStateResponse, FilterBundleResponse,
    GetFilterBundleRequest, GetTlsCertificateRequest, HeartbeatRequest, HeartbeatResponse,
    RegisterNodeRequest, RegisterNodeResponse, RenewCertificateRequest, RenewCertificateResponse,
    StreamBlocklistRequest, StreamZoneDeltasRequest, StreamZoneSnapshotRequest, SyncAction,
    TlsCertificateResponse, ZoneDelta, ZoneSnapshot, ZoneState,
};
use serde::{Deserialize, Serialize};
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::control_plane::{ControlPlane, CpError};
use crate::security;
use crate::snapshot;
use crate::tls::{CertResponse, node_id};

/// Catch-up by deltas only within this many revisions (docs/03 §4.1); beyond it, snapshot.
pub const MAX_DELTA_REVISIONS: i64 = 50;

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[derive(Debug, Clone)]
pub struct Gateway {
    pub pool: Pool,
    pub cp: ControlPlane,
    /// `node_id` -> (may sync, checked at): avoids a database round trip per RPC.
    pub nodes: Arc<Mutex<HashMap<String, (bool, Instant)>>>,
    /// Shared key-encryption key (docs/12 §1); `None` disables DNSSEC/TSIG/TLS material.
    pub kek: Option<Arc<crate::secrets::Kek>>,
    /// Query log storage (docs/11 §9).
    pub sink: Arc<dyn crate::telemetry::QueryLogSink>,
    /// Signed snapshots per (zone, serial): identical signatures on every node.
    pub signed: Arc<security::SignedCache>,
}

/// How long a node's authorization is cached; isolation takes effect within this window.
const NODE_CACHE_TTL: Duration = Duration::from_secs(15);

impl Gateway {
    /// Caller's node id, only if it is a registered, non-isolated node. Any other certificate signed
    /// by the CA (the gateway's or the NATS server's own) is rejected for data RPCs.
    pub(crate) async fn authorize<T>(&self, request: &Request<T>) -> Result<String, Status> {
        let node = node_id(request)?;
        let cached = self.nodes.lock().ok().and_then(|c| c.get(&node).copied());
        let allowed = match cached {
            Some((allowed, at)) if at.elapsed() < NODE_CACHE_TTL => allowed,
            _ => {
                let client = self.pool.get().await.map_err(internal)?;
                let allowed = client
                    .query_opt(
                        "SELECT status FROM gw_v1_nodes WHERE node_id::text = $1",
                        &[&node],
                    )
                    .await
                    .map_err(internal)?
                    .is_some_and(|r| r.get::<_, String>(0) != "isolated");
                if let Ok(mut cache) = self.nodes.lock() {
                    cache.insert(node.clone(), (allowed, Instant::now()));
                }
                allowed
            }
        };
        if allowed {
            Ok(node)
        } else {
            Err(Status::permission_denied("node unknown or isolated"))
        }
    }
}

pub fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "database error");
    Status::internal("database unavailable")
}

#[tonic::async_trait]
impl SyncService for Gateway {
    async fn check_state(
        &self,
        request: Request<CheckStateRequest>,
    ) -> Result<Response<CheckStateResponse>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let client = self.pool.get().await.map_err(internal)?;
        // (serial, signed): signed zones only ever sync by snapshot (docs/12 §2.2).
        let current: HashMap<String, (u64, bool)> = client
            .query(
                "SELECT zone_id::text, serial, coalesce((snapshot->'dnssec'->>'enabled')::boolean, false) FROM gw_v1_zone_snapshot",
                &[],
            )
            .await
            .map_err(internal)?
            .iter()
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    (u64::try_from(r.get::<_, i64>(1)).unwrap_or_default(), r.get::<_, bool>(2)),
                )
            })
            .collect();
        // Per local (zone, serial): is that serial still in the history, and how many revisions are newer?
        let ids: Vec<String> = req.zones.iter().map(|z| z.zone_id.clone()).collect();
        let serials: Vec<i64> = req
            .zones
            .iter()
            .map(|z| i64::try_from(z.serial).unwrap_or(-1))
            .collect();
        let deltable: HashMap<String, bool> = client
            .query(
                "SELECT l.zone_id, bool_or(r.serial = l.serial) AND count(*) FILTER (WHERE r.serial > l.serial) <= $3 \
                 FROM unnest($1::text[], $2::bigint[]) AS l(zone_id, serial) \
                 JOIN gw_v1_zone_revisions r ON r.zone_id::text = l.zone_id \
                 GROUP BY l.zone_id",
                &[&ids, &serials, &MAX_DELTA_REVISIONS],
            )
            .await
            .map_err(internal)?
            .iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, Option<bool>>(1).unwrap_or(false)))
            .collect();
        let local: HashMap<&str, u64> = req
            .zones
            .iter()
            .map(|z| (z.zone_id.as_str(), z.serial))
            .collect();
        let mut zones: Vec<ZoneState> = current
            .iter()
            .map(|(id, &(serial, signed))| {
                let action = match local.get(id.as_str()) {
                    Some(&s) if s == serial => SyncAction::UpToDate,
                    Some(_) if !signed && deltable.get(id).copied().unwrap_or(false) => {
                        SyncAction::Deltas
                    }
                    _ => SyncAction::Snapshot,
                };
                ZoneState {
                    zone_id: id.clone(),
                    current_serial: serial,
                    action: action.into(),
                }
            })
            .collect();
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
        let filter_revision = filter_revision(&client).await;
        tracing::debug!(%node, zones = zones.len(), filter_revision, "check_state");
        Ok(Response::new(CheckStateResponse {
            zones,
            filter_revision,
            views: views(&client).await.map_err(internal)?,
            config_revision: 0,
        }))
    }

    type StreamZoneSnapshotStream = BoxStream<ZoneSnapshot>;

    async fn stream_zone_snapshot(
        &self,
        request: Request<StreamZoneSnapshotRequest>,
    ) -> Result<Response<Self::StreamZoneSnapshotStream>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let client = self.pool.get().await.map_err(internal)?;
        let ids: Option<Vec<String>> = (!req.zone_ids.is_empty()).then_some(req.zone_ids);
        let rows = client
            .query(
                "SELECT zone_id::text, view_id::text, zone_name, serial, snapshot FROM gw_v1_zone_snapshot \
                 WHERE $1::text[] IS NULL OR zone_id::text = ANY($1)",
                &[&ids],
            )
            .await
            .map_err(internal)?;
        tracing::info!(%node, zones = rows.len(), "stream_zone_snapshot");

        // A row that breaks the contract (or cannot be signed) is logged and skipped: other zones still sync.
        // shortcut: rows are materialized (and signed) before streaming; switch to a cursor past ~10k zones.
        let mut items: Vec<Result<ZoneSnapshot, Status>> = Vec::with_capacity(rows.len());
        for r in rows {
            let zone_id: String = r.get(0);
            let (mut snap, json) =
                match snapshot::to_proto(zone_id.clone(), r.get(1), r.get(2), r.get(3), r.get(4)) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::error!(%zone_id, error = %e, "snapshot contract mismatch");
                        continue;
                    }
                };
            if let Err(e) = security::finish_snapshot(
                &client,
                self.kek.as_deref(),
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
        let from =
            i64::try_from(req.from_serial).map_err(|_| Status::invalid_argument("serial"))?;
        let client = self.pool.get().await.map_err(internal)?;
        let rows = client
            .query(
                "SELECT zone_name, serial, snapshot FROM gw_v1_zone_revisions \
                 WHERE zone_id::text = $1 AND serial >= $2 ORDER BY serial LIMIT $3",
                &[&req.zone_id, &from, &(MAX_DELTA_REVISIONS + 2)],
            )
            .await
            .map_err(internal)?;
        let first_serial = rows.first().map(|r| r.get::<_, i64>(1));
        if first_serial != Some(from)
            || i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_DELTA_REVISIONS + 1
        {
            return Err(Status::failed_precondition(
                "serial outside the delta window; request a snapshot",
            ));
        }
        let mut deltas = Vec::with_capacity(rows.len().saturating_sub(1));
        for pair in rows.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            let mut d = snapshot::delta(
                &req.zone_id,
                &b.get::<_, String>(0),
                u64::try_from(a.get::<_, i64>(1)).unwrap_or_default(),
                Some(a.get(2)),
                u64::try_from(b.get::<_, i64>(1)).unwrap_or_default(),
                b.get(2),
            )
            .map_err(|e| Status::data_loss(format!("revision contract mismatch: {e}")))?;
            d.tsig = delta_tsig(&client, self.kek.as_deref(), &b.get(2))
                .await
                .map_err(internal)?;
            deltas.push(Ok(d));
        }
        tracing::info!(%node, zone_id = %req.zone_id, deltas = deltas.len(), "stream_zone_deltas");
        Ok(Response::new(Box::pin(tokio_stream::iter(deltas))))
    }

    async fn get_filter_bundle(
        &self,
        request: Request<GetFilterBundleRequest>,
    ) -> Result<Response<FilterBundleResponse>, Status> {
        let node = self.authorize(&request).await?;
        let client = self.pool.get().await.map_err(internal)?;
        let row = client
            .query_opt(
                "SELECT revision, bundle::text FROM gw_v1_filter_bundle ORDER BY revision DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("no filter bundle published yet"))?;
        let revision = u64::try_from(row.get::<_, i64>(0)).unwrap_or_default();
        tracing::info!(%node, revision, "get_filter_bundle");
        Ok(Response::new(FilterBundleResponse {
            revision,
            bundle_json: row.get(1),
        }))
    }

    type StreamBlocklistStream = BoxStream<BlocklistChunk>;

    async fn stream_blocklist(
        &self,
        request: Request<StreamBlocklistRequest>,
    ) -> Result<Response<Self::StreamBlocklistStream>, Status> {
        let node = self.authorize(&request).await?;
        let req = request.into_inner();
        let client = self.pool.get().await.map_err(internal)?;
        let row = client
            .query_opt(
                "SELECT sha256::text, content FROM gw_v1_blocklists WHERE id::text = $1",
                &[&req.blocklist_id],
            )
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("blocklist not published"))?;
        let (sha256, content): (String, String) = (row.get(0), row.get(1));
        let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
        tracing::info!(%node, blocklist = %req.blocklist_id, entries = lines.len(), "stream_blocklist");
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
        _request: Request<magic_dns_proto::v1::GetNodeConfigRequest>,
    ) -> Result<Response<magic_dns_proto::v1::NodeConfig>, Status> {
        Err(Status::unimplemented("GetNodeConfig: Onda 12 (B3)"))
    }

    async fn forward_update(
        &self,
        _request: Request<magic_dns_proto::v1::ForwardUpdateRequest>,
    ) -> Result<Response<magic_dns_proto::v1::ForwardUpdateResponse>, Status> {
        Err(Status::unimplemented("ForwardUpdate: Onda 12 (B4)"))
    }
}

/// Lines per `BlocklistChunk` (docs/10 §4).
const BLOCKLIST_CHUNK: usize = 50_000;

/// Split-horizon views (docs/14 §1); empty only when the contract view does not exist (Control Plane older
/// than Onda 10). Any other error fails `CheckState`: an empty list would put every zone in the default view.
async fn views(
    client: &deadpool_postgres::Object,
) -> Result<Vec<magic_dns_proto::v1::ViewDef>, tokio_postgres::Error> {
    match client
        .query(
            "SELECT view_id::text, name, coalesce(match_cidrs, '{}')::text[], priority::int FROM gw_v1_views",
            &[],
        )
        .await
    {
        Ok(rows) => Ok(rows
            .iter()
            .map(|r| magic_dns_proto::v1::ViewDef {
                view_id: r.get(0),
                name: r.get(1),
                cidrs: r.get(2),
                priority: r.get(3),
                isolated: false,
            })
            .collect()),
        Err(e) if e.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Current filter bundle revision; 0 when none is published (or the views are not there yet).
async fn filter_revision(client: &deadpool_postgres::Object) -> u64 {
    match client
        .query_opt("SELECT max(revision) FROM gw_v1_filter_bundle", &[])
        .await
    {
        Ok(row) => row
            .and_then(|r| r.get::<_, Option<i64>>(0))
            .and_then(|r| u64::try_from(r).ok())
            .unwrap_or(0),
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

#[derive(Debug, Serialize)]
struct ZoneSerialBody {
    zone_id: String,
    serial: u64,
}

#[derive(Debug, Serialize)]
struct HeartbeatBody {
    version: String,
    uptime_seconds: u64,
    zones: Vec<ZoneSerialBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<CacheBody>,
}

#[derive(Debug, Serialize)]
struct CacheBody {
    recursion_enabled: bool,
    entries: u64,
    hits: u64,
    misses: u64,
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

#[tonic::async_trait]
impl NodeService for Gateway {
    async fn get_tls_certificate(
        &self,
        request: Request<GetTlsCertificateRequest>,
    ) -> Result<Response<TlsCertificateResponse>, Status> {
        let node = self.authorize(&request).await?;
        let client = self.pool.get().await.map_err(internal)?;
        let found = security::tls_certificate(&client, self.kek.as_deref(), &node)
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
        let req = request.into_inner();
        let body = HeartbeatBody {
            version: req.version,
            uptime_seconds: req.uptime_seconds,
            zones: req
                .zones
                .into_iter()
                .map(|z| ZoneSerialBody {
                    zone_id: z.zone_id,
                    serial: z.serial,
                })
                .collect(),
            cache: req.cache.map(|c| CacheBody {
                recursion_enabled: c.recursion_enabled,
                entries: c.entries,
                hits: c.hits,
                misses: c.misses,
            }),
        };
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
    client: &tokio_postgres::Client,
    kek: Option<&crate::secrets::Kek>,
    snapshot: &serde_json::Value,
) -> anyhow::Result<Option<magic_dns_proto::v1::TsigKey>> {
    let parsed: snapshot::SnapshotJson = serde_json::from_value(snapshot.clone())?;
    match parsed.tsig_name() {
        Some(name) => security::tsig(client, kek, name).await,
        None => Ok(None),
    }
}
