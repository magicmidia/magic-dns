//! System logs (docs/16 B12): node batches (`PushNodeLogs`) and the gateway's own `tracing` events go to
//! `system_logs`; `xfr` entries also become rows of `zone_transfers`. PostgreSQL uses `COPY` and
//! `pg_notify('magicdns_system_logs')` for the live view; MySQL/SQLite use batched `INSERT`s.

use std::collections::HashMap;
use std::time::Duration;

use bytes::Bytes;
use magic_dns_proto::v1::NodeLogEntry;
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;

use crate::db::{self, Db, on_db};
use crate::telemetry::{escape, plain_timestamp, timestamp, truncate};

const COLUMNS: &str = "logged_at, source, node_id, level, target, message, fields";
const LEVELS: [&str; 5] = ["DEBUG", "INFO", "NOTICE", "WARN", "ERROR"];

fn level(raw: &str) -> &'static str {
    let upper = raw.to_ascii_uppercase();
    match upper.as_str() {
        "WARNING" => "WARN",
        "TRACE" => "DEBUG",
        other => LEVELS
            .iter()
            .find(|l| **l == other)
            .copied()
            .unwrap_or("INFO"),
    }
}

/// Stores `entries`; returns how many `system_logs` rows were written.
///
/// # Errors
/// Database errors.
pub async fn write(
    db: &Db,
    source: &str,
    node_id: Option<&str>,
    entries: &[NodeLogEntry],
) -> anyhow::Result<u64> {
    if entries.is_empty() {
        return Ok(0);
    }
    let fields_json = |e: &NodeLogEntry| serde_json::to_string(&e.fields).unwrap_or_default();
    let written = if let Some(pg) = db.pg() {
        let mut text = String::with_capacity(entries.len() * 128);
        for e in entries {
            let cols = [
                Some(timestamp(e.logged_at_us)),
                Some(truncate(source, 40)),
                node_id.map(str::to_owned),
                Some(level(&e.level).to_owned()),
                Some(truncate(&e.target, 60)),
                Some(truncate(&e.message, 8_192)),
                Some(fields_json(e)),
            ];
            for (i, c) in cols.iter().enumerate() {
                if i > 0 {
                    text.push('\t');
                }
                match c {
                    Some(v) => escape(&mut text, v),
                    None => text.push_str("\\N"),
                }
            }
            text.push('\n');
        }
        let mut conn = pg.acquire().await?;
        let mut copy = conn
            .copy_in_raw(&format!("COPY system_logs ({COLUMNS}) FROM STDIN"))
            .await?;
        copy.send(Bytes::from(text)).await?;
        let written = copy.finish().await?;
        let max_level = entries
            .iter()
            .map(|e| level(&e.level))
            .max_by_key(|l| LEVELS.iter().position(|x| x == l))
            .unwrap_or("INFO");
        sqlx::query("SELECT pg_notify('magicdns_system_logs', $1)")
            .bind(serde_json::json!({"count": written, "max_level": max_level}).to_string())
            .execute(pg)
            .await?;
        written
    } else {
        let mut written = 0;
        for chunk in entries.chunks(500) {
            let values = vec!["(?, ?, ?, ?, ?, ?, ?)"; chunk.len()].join(", ");
            let sql = format!("INSERT INTO system_logs ({COLUMNS}) VALUES {values}");
            written += on_db!(db, pool => {
                let mut q = sqlx::query(&sql);
                for e in chunk {
                    q = q
                        .bind(plain_timestamp(e.logged_at_us))
                        .bind(truncate(source, 40))
                        .bind(node_id)
                        .bind(level(&e.level))
                        .bind(truncate(&e.target, 60))
                        .bind(truncate(&e.message, 8_192))
                        .bind(fields_json(e));
                }
                q.execute(pool).await?.rows_affected()
            });
        }
        written
    };
    for e in entries.iter().filter(|e| e.target == "xfr") {
        if let Err(err) = transfer(db, node_id, e).await {
            // Not retried: the system_logs row already tells the story.
            tracing::warn!(target: "magic_dns_gateway::logs", error = %err, "zone_transfers row not written");
        }
    }
    Ok(written)
}

/// One `zone_transfers` row from an `xfr` entry (fields: `zone`, `zone_id`?, `kind`, `peer`, `from_serial`,
/// `to_serial`, `duration_ms`, `status`).
async fn transfer(db: &Db, node_id: Option<&str>, e: &NodeLogEntry) -> anyhow::Result<()> {
    let f = |k: &str| e.fields.get(k).map(String::as_str).unwrap_or_default();
    let int = |k: &str| f(k).parse::<i64>().ok();
    let zone_name = f("zone").to_ascii_lowercase();
    let zone_id = match e.fields.get("zone_id") {
        Some(id) => Some(id.clone()),
        None => zone_id_by_name(db, &zone_name).await?,
    };
    let created_at = if db.pg().is_some() {
        timestamp(e.logged_at_us)
    } else {
        plain_timestamp(e.logged_at_us)
    };
    let sql = db.sql(db.pick(
        "INSERT INTO zone_transfers (id, zone_id, zone_name, kind, node_id, peer, from_serial, to_serial, duration_ms, status, message, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)",
        "INSERT INTO zone_transfers (id, zone_id, zone_name, kind, node_id, peer, from_serial, to_serial, duration_ms, status, message, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        "INSERT INTO zone_transfers (id, zone_id, zone_name, kind, node_id, peer, from_serial, to_serial, duration_ms, status, message, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    ));
    on_db!(db, pool => {
        sqlx::query(&sql)
            .bind(ulid())
            .bind(zone_id)
            .bind(truncate(&zone_name, 255))
            .bind(truncate(f("kind"), 10))
            .bind(node_id)
            .bind(truncate(f("peer"), 255))
            .bind(int("from_serial"))
            .bind(int("to_serial"))
            .bind(int("duration_ms"))
            .bind(truncate(f("status"), 10))
            .bind(truncate(&e.message, 2_000))
            .bind(created_at)
            .execute(pool)
            .await?;
    });
    Ok(())
}

/// The zone's id when exactly one zone has that name (a name served by several views stays NULL).
async fn zone_id_by_name(db: &Db, name: &str) -> anyhow::Result<Option<String>> {
    if name.is_empty() {
        return Ok(None);
    }
    let sql = db.sql("SELECT zone_id FROM gw_v1_zone_snapshot WHERE zone_name = $1 LIMIT 2");
    let ids: Vec<String> = on_db!(db, pool => {
        sqlx::query(&sql)
            .bind(name)
            .fetch_all(pool)
            .await?
            .iter()
            .map(|r| db::text(r, 0).map(Option::unwrap_or_default))
            .collect::<Result<_, sqlx::Error>>()?
    });
    Ok((ids.len() == 1).then(|| ids[0].clone()))
}

/// Lowercase ULID (the Control Plane's primary keys).
fn ulid() -> String {
    const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let ms = u128::try_from(crate::telemetry::now_us() / 1_000).unwrap_or_default();
    let mut random = [0u8; 10];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
    let value = (ms << 80)
        | random
            .iter()
            .fold(0u128, |acc, b| (acc << 8) | u128::from(*b));
    (0..26)
        .rev()
        .map(|i| char::from(CROCKFORD[usize::try_from((value >> (i * 5)) & 31).unwrap_or(0)]))
        .collect()
}

/// `tracing` layer that ships the gateway's own events (INFO and up) to `system_logs` (`source = gateway`).
#[derive(Debug, Clone)]
pub struct GatewayLogs {
    tx: mpsc::Sender<NodeLogEntry>,
}

/// Bounded like the node's queue; full = the event is dropped (logging never blocks the gateway).
const QUEUE: usize = 4_096;

impl GatewayLogs {
    /// The layer and the receiving end for [`run`].
    #[must_use]
    pub fn new() -> (Self, mpsc::Receiver<NodeLogEntry>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        (Self { tx }, rx)
    }
}

#[derive(Default)]
struct Collect {
    message: String,
    fields: HashMap<String, String>,
}

impl Visit for Collect {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields
                .insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            self.fields
                .insert(field.name().to_owned(), value.to_owned());
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for GatewayLogs {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        // Own writer and the database driver are skipped: a failing write must not feed itself.
        if *meta.level() > tracing::Level::INFO
            || meta.target().starts_with("sqlx")
            || meta.target() == "magic_dns_gateway::logs"
        {
            return;
        }
        let mut collect = Collect::default();
        event.record(&mut collect);
        let _ = self.tx.try_send(NodeLogEntry {
            logged_at_us: crate::telemetry::now_us(),
            level: level(meta.level().as_str()).to_owned(),
            target: meta
                .target()
                .trim_start_matches("magic_dns_gateway::")
                .to_owned(),
            message: collect.message,
            fields: collect.fields,
        });
    }
}

/// Drains the gateway's events: up to 500 per batch, every 2 s.
pub async fn run(db: Db, mut rx: mpsc::Receiver<NodeLogEntry>) {
    let mut batch = Vec::with_capacity(500);
    loop {
        let flush = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(flush);
        loop {
            tokio::select! {
                () = &mut flush => break,
                entry = rx.recv() => match entry {
                    Some(e) => {
                        batch.push(e);
                        if batch.len() >= 500 {
                            break;
                        }
                    }
                    None => return,
                },
            }
        }
        if !batch.is_empty() {
            if let Err(e) = write(&db, "gateway", None, &batch).await {
                tracing::warn!(target: "magic_dns_gateway::logs", error = %e, lost = batch.len(), "gateway logs not stored");
            }
            batch.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_stores_logs_and_transfers() {
        let db = Db::connect("sqlite::memory:", 1).expect("db");
        let Db::Lite(pool) = &db else { unreachable!() };
        sqlx::raw_sql(
            "CREATE TABLE system_logs (logged_at text, source text, node_id text, level text, target text, message text, fields text);
             CREATE TABLE zone_transfers (id text primary key, zone_id text, zone_name text, kind text, node_id text, peer text,
               from_serial integer, to_serial integer, duration_ms integer, status text, message text, created_at text);
             CREATE TABLE gw_v1_zone_snapshot (zone_id text, zone_name text);
             INSERT INTO gw_v1_zone_snapshot VALUES ('01ZONE', 'corp.test.');",
        )
        .execute(pool)
        .await
        .expect("schema");
        let entries = [
            NodeLogEntry {
                logged_at_us: 1_000_000,
                level: "error".into(),
                target: "sync".into(),
                message: "gateway unreachable".into(),
                fields: HashMap::new(),
            },
            NodeLogEntry {
                logged_at_us: 2_000_000,
                level: "INFO".into(),
                target: "xfr".into(),
                message: "IXFR done".into(),
                fields: HashMap::from([
                    ("zone".into(), "corp.test.".into()),
                    ("kind".into(), "ixfr".into()),
                    ("peer".into(), "192.0.2.1".into()),
                    ("from_serial".into(), "1".into()),
                    ("to_serial".into(), "2".into()),
                    ("duration_ms".into(), "12".into()),
                    ("status".into(), "ok".into()),
                ]),
            },
        ];
        assert_eq!(
            write(&db, "node", Some("01NODE"), &entries)
                .await
                .expect("write"),
            2
        );
        let level: String =
            sqlx::query_scalar("SELECT level FROM system_logs WHERE target = 'sync'")
                .fetch_one(pool)
                .await
                .expect("row");
        assert_eq!(level, "ERROR");
        let (zone_id, to, id): (String, i64, String) =
            sqlx::query_as("SELECT zone_id, to_serial, id FROM zone_transfers")
                .fetch_one(pool)
                .await
                .expect("transfer");
        assert_eq!((zone_id.as_str(), to, id.len()), ("01ZONE", 2, 26));
    }
}
