//! Control Plane changes → NATS (docs/07 §3–4, docs/16 B2/B3/§8.2). On PostgreSQL the Control Plane announces
//! committed changes with `NOTIFY`; on MySQL/SQLite the gateway polls the contract views every second and
//! publishes what changed. Lost messages are tolerated: nodes reconcile through `CheckState`.

use std::collections::HashMap;
use std::time::Duration;

use magic_dns_proto::v1::node_command::Kind;
use magic_dns_proto::v1::{ConfigUpdated, NodeCommand, ZoneDelta};
use prost::Message;
use serde::Deserialize;

use crate::db::{self, Db, on_db};
use crate::services;
use crate::snapshot;

/// Zones bound to no cluster (docs/16 §2.7).
pub const SUBJECT_ZONE_DELTA: &str = "magicdns.zone.delta";
pub const SUBJECT_FILTER_UPDATED: &str = "magicdns.filter.updated";
/// Views changed (docs/14 §1): nodes run `CheckState` to fetch them.
pub const SUBJECT_VIEWS_UPDATED: &str = "magicdns.views.updated";
/// Node configuration changed (B3): nodes compare the revision and call `GetNodeConfig`.
pub const SUBJECT_CONFIG_UPDATED: &str = "magicdns.config.updated";

/// Deltas of zones bound to `cluster`.
#[must_use]
pub fn cluster_subject(cluster: &str) -> String {
    format!("magicdns.cluster.{cluster}.zone.delta")
}

#[derive(Debug, Default, Deserialize)]
pub struct ZoneChanged {
    pub zone_id: String,
    pub serial: Option<i64>,
    #[serde(default)]
    pub deleted: bool,
    /// Clusters that lost the zone: they get `ZoneDelta{deleted}` on their subjects.
    #[serde(default)]
    pub removed_clusters: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct NodeCommandNotice {
    node_id: String,
    command: String,
    #[serde(default)]
    domain: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FilterNotice {
    revision: u64,
}

#[derive(Debug, Deserialize)]
struct ConfigNotice {
    revision: u64,
}

/// Everything a publication needs.
#[derive(Debug, Clone)]
pub struct Publisher {
    pub db: Db,
    pub nats: async_nats::Client,
    pub kek: Option<std::sync::Arc<crate::secrets::Kek>>,
}

/// Runs forever: LISTEN on PostgreSQL, polling elsewhere.
pub async fn run(p: Publisher) {
    loop {
        let result = match p.db.pg() {
            Some(pg) => listen(&p, pg).await,
            None => poll(&p).await,
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, "change feed stopped; restarting");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn listen(p: &Publisher, pg: &sqlx::PgPool) -> anyhow::Result<()> {
    let mut listener = sqlx::postgres::PgListener::connect_with(pg).await?;
    listener
        .listen_all([
            "magicdns_zone_changed",
            "magicdns_node_command",
            "magicdns_filter_changed",
            "magicdns_views_changed",
            "magicdns_node_config_changed",
        ])
        .await?;
    tracing::info!("listening for Control Plane changes");
    loop {
        let n = listener.recv().await?;
        let (channel, payload) = (n.channel(), n.payload());
        let result = match channel {
            "magicdns_zone_changed" => match serde_json::from_str(payload) {
                Ok(notice) => p.zone_changed(&notice).await,
                Err(e) => Err(e.into()),
            },
            "magicdns_node_command" => p.node_command(payload).await,
            "magicdns_filter_changed" => match serde_json::from_str::<FilterNotice>(payload) {
                Ok(n) => p.filter_changed(n.revision).await,
                Err(e) => Err(e.into()),
            },
            "magicdns_views_changed" => p.views_changed().await,
            "magicdns_node_config_changed" => match serde_json::from_str::<ConfigNotice>(payload) {
                Ok(n) => p.config_changed(n.revision).await,
                Err(e) => Err(e.into()),
            },
            _ => Ok(()),
        };
        if let Err(e) = result {
            // Lost deltas are tolerated: nodes reconcile through CheckState.
            tracing::error!(%channel, error = %e, "failed to publish notification");
        }
    }
}

/// What the polling loop compares between rounds.
#[derive(Debug, Default, PartialEq)]
struct State {
    zones: HashMap<String, i64>,
    bindings: HashMap<String, Vec<String>>,
    filter: i64,
    views: String,
    configs: HashMap<String, i64>,
}

/// Polling interval on MySQL/SQLite (decisão 8-7b).
const POLL: Duration = Duration::from_secs(1);

async fn snapshot_state(db: &Db) -> anyhow::Result<State> {
    let pairs = |sql: &'static str| async move {
        let rows: Result<Vec<(String, i64)>, sqlx::Error> = on_db!(db, pool => {
            match sqlx::query(sql).fetch_all(pool).await {
                Ok(rows) => rows
                    .iter()
                    .map(|r| Ok((db::text(r, 0)?.unwrap_or_default(), db::int(r, 1)?.unwrap_or_default())))
                    .collect(),
                Err(e) => Err(e),
            }
        });
        match rows {
            Ok(rows) => Ok(rows.into_iter().collect::<HashMap<_, _>>()),
            Err(e) if db::missing_relation(&e) => Ok(HashMap::new()),
            Err(e) => Err(e),
        }
    };
    let filter = pairs("SELECT 'f', max(revision) FROM gw_v1_filter_bundle")
        .await?
        .into_values()
        .next()
        .unwrap_or_default();
    // Any change in the views' rows (names, CIDRs, priority, isolation) = one notification.
    let views: Result<String, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query("SELECT view_id, name, match_cidrs, priority, isolated FROM gw_v1_views ORDER BY view_id")
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    Ok(format!(
                        "{:?}|{:?}|{:?}|{:?}|{:?}",
                        db::text(r, 0)?,
                        db::text(r, 1)?,
                        db::json(r, 2)?,
                        db::int(r, 3)?,
                        db::int(r, 4)?
                    ))
                })
                .collect::<Result<Vec<_>, sqlx::Error>>()
                .map(|v| v.join("\n")),
            Err(e) => Err(e),
        }
    });
    let views = match views {
        Ok(v) => v,
        Err(e) if db::missing_relation(&e) => String::new(),
        Err(e) => return Err(e.into()),
    };
    Ok(State {
        zones: pairs("SELECT zone_id, serial FROM gw_v1_zone_snapshot").await?,
        bindings: services::zone_clusters(db).await?,
        filter,
        views,
        configs: pairs("SELECT node_id, revision FROM gw_v1_node_config").await?,
    })
}

/// Last id in the node command outbox (commands written before the gateway started are not replayed).
async fn outbox_head(db: &Db) -> anyhow::Result<i64> {
    let head: Result<Option<i64>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query("SELECT max(id) FROM gw_v1_node_command_outbox").fetch_one(pool).await {
            Ok(row) => db::int(&row, 0),
            Err(e) => Err(e),
        }
    });
    match head {
        Ok(id) => Ok(id.unwrap_or_default()),
        Err(e) if db::missing_relation(&e) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// One row of `gw_v1_node_command_outbox`: `(id, node_id or all nodes, command, payload)`.
type OutboxRow = (i64, Option<String>, String, Option<serde_json::Value>);

async fn outbox(db: &Db, after: i64) -> anyhow::Result<Vec<OutboxRow>> {
    let sql = db.sql(
        "SELECT id, node_id, command, payload FROM gw_v1_node_command_outbox          WHERE id > $1 ORDER BY id LIMIT 500",
    );
    let rows: Result<Vec<OutboxRow>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(after).fetch_all(pool).await {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    Ok((
                        db::int(r, 0)?.unwrap_or_default(),
                        db::text(r, 1)?.filter(|n| !n.is_empty()),
                        db::text(r, 2)?.unwrap_or_default(),
                        db::json(r, 3)?,
                    ))
                })
                .collect(),
            Err(e) => Err(e),
        }
    });
    match rows {
        Ok(rows) => Ok(rows),
        Err(e) if db::missing_relation(&e) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

async fn poll(p: &Publisher) -> anyhow::Result<()> {
    let mut before = snapshot_state(&p.db).await?;
    let mut command_head = outbox_head(&p.db).await?;
    tracing::info!("polling Control Plane revisions every second (MySQL/SQLite)");
    loop {
        tokio::time::sleep(POLL).await;
        for (id, node, command, payload) in outbox(&p.db, command_head).await? {
            command_head = id;
            let domain = payload
                .as_ref()
                .and_then(|v| v.get("domain"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let nodes = match node {
                Some(node) => vec![node],
                None => all_nodes(&p.db).await?,
            };
            for node in nodes {
                if let Err(e) = p.send_command(&node, &command, domain.clone()).await {
                    tracing::error!(node_id = %node, error = %e, "failed to publish node command");
                }
            }
        }
        let now = snapshot_state(&p.db).await?;
        if now == before {
            continue;
        }
        for (zone, serial) in &now.zones {
            let removed: Vec<String> = before
                .bindings
                .get(zone)
                .map(|old| {
                    old.iter()
                        .filter(|c| !now.bindings.get(zone).is_some_and(|n| n.contains(c)))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let rebound = before.bindings.get(zone) != now.bindings.get(zone);
            if before.zones.get(zone) != Some(serial) || rebound {
                let notice = ZoneChanged {
                    zone_id: zone.clone(),
                    serial: Some(*serial),
                    deleted: false,
                    removed_clusters: removed,
                };
                if let Err(e) = p.zone_changed(&notice).await {
                    tracing::error!(zone_id = %zone, error = %e, "failed to publish zone change");
                }
            }
        }
        for zone in before.zones.keys().filter(|z| !now.zones.contains_key(*z)) {
            let notice = ZoneChanged {
                zone_id: zone.clone(),
                deleted: true,
                removed_clusters: before.bindings.get(zone).cloned().unwrap_or_default(),
                ..ZoneChanged::default()
            };
            if let Err(e) = p.zone_changed(&notice).await {
                tracing::error!(zone_id = %zone, error = %e, "failed to publish zone deletion");
            }
        }
        if now.filter != before.filter {
            p.filter_changed(u64::try_from(now.filter).unwrap_or_default())
                .await?;
        }
        if now.views != before.views {
            p.views_changed().await?;
        }
        if let Some(rev) = now
            .configs
            .iter()
            .filter(|(node, rev)| before.configs.get(*node) != Some(rev))
            .map(|(_, rev)| *rev)
            .max()
        {
            p.config_changed(u64::try_from(rev).unwrap_or_default())
                .await?;
        }
        before = now;
    }
}

/// Targets of an outbox command without `node_id` (nodes only read their own command subject).
async fn all_nodes(db: &Db) -> anyhow::Result<Vec<String>> {
    let nodes: Result<Vec<String>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query("SELECT node_id FROM gw_v1_nodes").fetch_all(pool).await {
            Ok(rows) => rows.iter().map(|r| Ok(db::text(r, 0)?.unwrap_or_default())).collect(),
            Err(e) => Err(e),
        }
    });
    Ok(nodes?)
}

impl Publisher {
    /// Subjects a zone's deltas go to: the global one, or one per bound cluster.
    async fn subjects(&self, zone_id: &str) -> anyhow::Result<Vec<String>> {
        let bindings = services::zone_clusters(&self.db).await?;
        Ok(match bindings.get(zone_id) {
            Some(clusters) => clusters.iter().map(|c| cluster_subject(c)).collect(),
            None => vec![SUBJECT_ZONE_DELTA.to_owned()],
        })
    }

    async fn zone_changed(&self, notice: &ZoneChanged) -> anyhow::Result<()> {
        let gone = ZoneDelta {
            zone_id: notice.zone_id.clone(),
            deleted: true,
            ..Default::default()
        };
        for cluster in &notice.removed_clusters {
            self.nats
                .publish(cluster_subject(cluster), gone.encode_to_vec().into())
                .await?;
        }
        if notice.deleted {
            // The bindings are gone with the zone: every node listens on the global subject.
            self.nats
                .publish(SUBJECT_ZONE_DELTA, gone.encode_to_vec().into())
                .await?;
            tracing::info!(zone_id = %notice.zone_id, "zone deletion published");
            return Ok(());
        }
        let serial = notice
            .serial
            .ok_or_else(|| anyhow::anyhow!("serial missing"))?;
        let sql = self.db.sql(
            "SELECT zone_name, serial, snapshot FROM gw_v1_zone_revisions \
             WHERE zone_id = $1 AND serial <= $2 ORDER BY serial DESC LIMIT 2",
        );
        let rows = services::revisions(&self.db, &sql, &notice.zone_id, serial).await?;
        let Some(current) = rows.first() else {
            anyhow::bail!("revision {serial} of zone {} not found", notice.zone_id);
        };
        let previous = rows.get(1);
        let mut delta = snapshot::delta(
            &notice.zone_id,
            &current.0,
            previous.map_or(0, |p| u64::try_from(p.1).unwrap_or_default()),
            previous.map(|p| p.2.clone()),
            u64::try_from(current.1).unwrap_or_default(),
            current.2.clone(),
        )?;
        delta.tsig = services::delta_tsig(&self.db, self.kek.as_deref(), &current.2).await?;
        delta.update = Some(
            crate::security::update_config(&self.db, self.kek.as_deref(), &notice.zone_id).await?,
        );
        let payload: bytes::Bytes = delta.encode_to_vec().into();
        let subjects = self.subjects(&notice.zone_id).await?;
        for subject in &subjects {
            self.nats.publish(subject.clone(), payload.clone()).await?;
        }
        tracing::info!(zone_id = %delta.zone_id, to = delta.to_serial, subjects = subjects.len(), removed = notice.removed_clusters.len(), "delta published");
        Ok(())
    }

    async fn node_command(&self, payload: &str) -> anyhow::Result<()> {
        let notice: NodeCommandNotice = serde_json::from_str(payload)?;
        self.send_command(&notice.node_id, &notice.command, notice.domain)
            .await
    }

    async fn send_command(
        &self,
        node_id: &str,
        command: &str,
        domain: Option<String>,
    ) -> anyhow::Result<()> {
        let kind = match command {
            "resync" => Kind::Resync,
            "cache_flush" => Kind::CacheFlush,
            other => anyhow::bail!("unknown node command {other}"),
        };
        let message = NodeCommand {
            kind: kind.into(),
            domain: domain.unwrap_or_default(),
        };
        self.nats
            .publish(
                format!("magicdns.node.{node_id}.command"),
                message.encode_to_vec().into(),
            )
            .await?;
        tracing::info!(%node_id, %command, "node command published");
        Ok(())
    }

    async fn filter_changed(&self, revision: u64) -> anyhow::Result<()> {
        let update = magic_dns_proto::v1::FilterUpdated { revision };
        self.nats
            .publish(SUBJECT_FILTER_UPDATED, update.encode_to_vec().into())
            .await?;
        tracing::info!(revision, "filter update published");
        Ok(())
    }

    async fn views_changed(&self) -> anyhow::Result<()> {
        self.nats
            .publish(SUBJECT_VIEWS_UPDATED, bytes::Bytes::new())
            .await?;
        Ok(())
    }

    async fn config_changed(&self, revision: u64) -> anyhow::Result<()> {
        self.nats
            .publish(
                SUBJECT_CONFIG_UPDATED,
                ConfigUpdated { revision }.encode_to_vec().into(),
            )
            .await?;
        tracing::info!(revision, "node config update published");
        Ok(())
    }
}
