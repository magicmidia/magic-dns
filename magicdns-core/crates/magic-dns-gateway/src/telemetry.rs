//! Query log ingest (docs/11 §3, docs/16 B5/B6): `TelemetryService.PushQueryLogs` → `COPY query_logs` →
//! `pg_notify`. Storage sits behind [`QueryLogSink`]: `PostgreSQL` (partitioned table), `TimescaleDB` (hypertable,
//! `MAGICDNS_GATEWAY_QUERY_LOG_SINK=timescale`) or, on `MySQL`/`SQLite`, batched `INSERT`s.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use magic_dns_proto::v1::telemetry_service_server::TelemetryService;
use magic_dns_proto::v1::{
    NodeLogBatch, PushNodeLogsResponse, PushQueryLogsResponse, QueryLog, QueryLogBatch,
};
use sqlx::PgPool;
use tonic::{Request, Response, Status};

use crate::db::{Db, on_db};
use crate::services::{Gateway, internal};

/// Destination of query log batches.
#[tonic::async_trait]
pub trait QueryLogSink: std::fmt::Debug + Send + Sync {
    /// Stores the batch; returns how many rows were written.
    async fn write(&self, node_id: &str, logs: &[QueryLog]) -> anyhow::Result<u64>;
}

/// `COPY` into `query_logs` of `copy` (the Control Plane's `PostgreSQL`, or `TimescaleDB`) and the live-tail
/// `pg_notify` on `notify` (always the Control Plane's `PostgreSQL`, where `telemetry:live` listens).
#[derive(Debug, Clone)]
pub struct CopySink {
    pub copy: PgPool,
    pub notify: PgPool,
}

/// Column order of the `COPY` (docs/11 §1 + `node_id` + docs/16 §2.7). Never reorder.
const COLUMNS: &str = "logged_at, node_id, client_ip, qname, qtype, rcode, protocol, source, latency_us, matched_rule, flags, answers, ede_code";

#[tonic::async_trait]
impl QueryLogSink for CopySink {
    async fn write(&self, node_id: &str, logs: &[QueryLog]) -> anyhow::Result<u64> {
        let mut text = String::with_capacity(logs.len() * 160);
        for log in logs {
            row(&mut text, node_id, log);
        }
        let mut conn = self.copy.acquire().await?;
        let mut copy = conn
            .copy_in_raw(&format!("COPY query_logs ({COLUMNS}) FROM STDIN"))
            .await?;
        copy.send(Bytes::from(text)).await?;
        let written = copy.finish().await?;
        if let Some(until) = logs.iter().map(|l| l.logged_at_us).max() {
            let payload = serde_json::json!({ "node_id": node_id, "count": written, "until": timestamp(until) });
            sqlx::query("SELECT pg_notify('magicdns_query_logs', $1)")
                .bind(payload.to_string())
                .execute(&self.notify)
                .await?;
        }
        Ok(written)
    }
}

/// MySQL/SQLite (docs/16 §8.2): plain table, `answers` as JSON text, no live-tail notification.
#[derive(Debug, Clone)]
pub struct SqlSink {
    pub db: Db,
}

/// Rows per `INSERT` (13 parameters each: far below the SQLite and MySQL limits).
const INSERT_ROWS: usize = 500;

#[tonic::async_trait]
impl QueryLogSink for SqlSink {
    async fn write(&self, node_id: &str, logs: &[QueryLog]) -> anyhow::Result<u64> {
        let mut written = 0;
        for chunk in logs.chunks(INSERT_ROWS) {
            let values = vec!["(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"; chunk.len()].join(", ");
            let sql = format!("INSERT INTO query_logs ({COLUMNS}) VALUES {values}");
            written += on_db!(&self.db, pool => {
                let mut q = sqlx::query(&sql);
                for log in chunk {
                    let f = Fields::of(log);
                    q = q
                        .bind(plain_timestamp(log.logged_at_us))
                        .bind(node_id)
                        .bind(f.ip)
                        .bind(f.qname)
                        .bind(f.qtype)
                        .bind(f.rcode)
                        .bind(f.protocol)
                        .bind(f.source)
                        .bind(f.latency_us)
                        .bind(f.matched_rule)
                        .bind(f.flags)
                        .bind(f.answers.map(|a| serde_json::Value::from(a).to_string()))
                        .bind(f.ede_code);
                }
                q.execute(pool).await?.rows_affected()
            });
        }
        Ok(written)
    }
}

/// Column values of one query log, bounded to the column sizes.
struct Fields {
    ip: Option<String>,
    qname: String,
    qtype: String,
    rcode: String,
    protocol: String,
    source: String,
    latency_us: i32,
    matched_rule: Option<String>,
    flags: i16,
    /// `None` for nodes older than Onda 12 (and for answers-less responses).
    answers: Option<Vec<String>>,
    ede_code: Option<i16>,
}

/// Answers kept per query (docs/16 P5).
const MAX_ANSWERS: usize = 8;

impl Fields {
    fn of(log: &QueryLog) -> Self {
        let ip = match log.client_ip.len() {
            4 => <[u8; 4]>::try_from(log.client_ip.as_slice())
                .ok()
                .map(IpAddr::from),
            16 => <[u8; 16]>::try_from(log.client_ip.as_slice())
                .ok()
                .map(IpAddr::from),
            _ => None,
        };
        Self {
            ip: ip.map(|ip| ip.to_canonical().to_string()),
            qname: truncate(&log.qname, 255),
            qtype: truncate(&log.qtype, 16),
            rcode: truncate(&log.rcode, 16),
            protocol: truncate(&log.protocol, 10),
            source: truncate(&log.source, 20),
            latency_us: i32::try_from(log.latency_us).unwrap_or(i32::MAX),
            matched_rule: (!log.matched_rule.is_empty()).then(|| truncate(&log.matched_rule, 255)),
            flags: i16::try_from(log.flags & 0x7FFF).unwrap_or_default(),
            answers: (!log.answers.is_empty()).then(|| {
                log.answers
                    .iter()
                    .take(MAX_ANSWERS)
                    .map(|a| truncate(a, 512))
                    .collect()
            }),
            ede_code: log.ede_code.map(|c| i16::try_from(c).unwrap_or(i16::MAX)),
        }
    }
}

/// One line of `COPY ... FROM STDIN` text format.
fn row(out: &mut String, node_id: &str, log: &QueryLog) {
    let f = Fields::of(log);
    let fields = [
        Some(timestamp(log.logged_at_us)),
        Some(node_id.to_owned()),
        f.ip,
        Some(f.qname),
        Some(f.qtype),
        Some(f.rcode),
        Some(f.protocol),
        Some(f.source),
        Some(f.latency_us.to_string()),
        f.matched_rule,
        Some(f.flags.to_string()),
        f.answers.map(|a| pg_array(&a)),
        f.ede_code.map(|c| c.to_string()),
    ];
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push('\t');
        }
        match field {
            Some(value) => escape(out, value),
            None => out.push_str("\\N"),
        }
    }
    out.push('\n');
}

/// PostgreSQL array literal of quoted elements (`{"a","b\"c"}`); the `COPY` escaping comes on top.
fn pg_array(items: &[String]) -> String {
    let mut out = String::from("{");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for c in item.chars() {
            if matches!(c, '"' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
    }
    out.push('}');
    out
}

pub(crate) fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

pub(crate) fn escape(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}

/// ISO-8601 UTC with microseconds from Unix microseconds (proleptic Gregorian, no time-zone database).
pub(crate) fn timestamp(us: i64) -> String {
    let mut out = plain_timestamp(us);
    out.push_str("+00");
    out
}

/// [`timestamp`] without the offset (MySQL `DATETIME`, SQLite text; both store UTC).
pub(crate) fn plain_timestamp(us: i64) -> String {
    let secs = us.div_euclid(1_000_000);
    let micros = us.rem_euclid(1_000_000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let mut out = String::with_capacity(32);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{micros:06}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    out
}

/// Node clocks are not trusted beyond this: future-dated rows would skew every "last N minutes" view,
/// and absurd values would fail the whole `COPY`.
const MAX_SKEW_US: i64 = 5 * 60 * 1_000_000;

pub(crate) fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// Clamps a timestamp further than `MAX_SKEW_US` from `now` to `now`; true when it moved.
pub(crate) fn clamp_time(at: &mut i64, now: i64) -> bool {
    if at.abs_diff(now) > MAX_SKEW_US.unsigned_abs() {
        *at = now;
        true
    } else {
        false
    }
}

/// Clamps every log's time; returns how many moved.
fn clamp_times(logs: &mut [QueryLog], now: i64) -> usize {
    logs.iter_mut()
        .filter_map(|l| clamp_time(&mut l.logged_at_us, now).then_some(()))
        .count()
}

/// Bounds a batch so a misbehaving node cannot make the gateway buffer gigabytes.
const MAX_BATCH: usize = 10_000;

#[tonic::async_trait]
impl TelemetryService for Gateway {
    async fn push_query_logs(
        &self,
        request: Request<QueryLogBatch>,
    ) -> Result<Response<PushQueryLogsResponse>, Status> {
        let node = self.authorize(&request).await?.id;
        let mut batch = request.into_inner();
        if batch.logs.len() > MAX_BATCH {
            return Err(Status::invalid_argument("batch above 10,000 logs"));
        }
        if batch.dropped > 0 {
            tracing::warn!(%node, dropped = batch.dropped, "node dropped query logs (queue full)");
        }
        let skewed = clamp_times(&mut batch.logs, now_us());
        if skewed > 0 {
            tracing::warn!(%node, skewed, "query log times off by more than 5 min; clamped to receive time (check the node clock)");
        }
        let written = self
            .sink
            .write(&node, &batch.logs)
            .await
            .map_err(internal)?;
        Ok(Response::new(PushQueryLogsResponse {
            accepted: u32::try_from(written).unwrap_or(u32::MAX),
        }))
    }

    async fn push_node_logs(
        &self,
        request: Request<NodeLogBatch>,
    ) -> Result<Response<PushNodeLogsResponse>, Status> {
        let node = self.authorize(&request).await?.id;
        let mut batch = request.into_inner();
        if batch.entries.len() > MAX_BATCH {
            return Err(Status::invalid_argument("batch above 10,000 entries"));
        }
        if batch.dropped > 0 {
            tracing::warn!(%node, dropped = batch.dropped, "node dropped system logs (queue full)");
        }
        let now = now_us();
        for e in &mut batch.entries {
            clamp_time(&mut e.logged_at_us, now);
        }
        let written = crate::logs::write(&self.db, "node", Some(&node), &batch.entries)
            .await
            .map_err(internal)?;
        Ok(Response::new(PushNodeLogsResponse {
            accepted: u32::try_from(written).unwrap_or(u32::MAX),
        }))
    }
}

/// Sink chosen by `MAGICDNS_GATEWAY_QUERY_LOG_SINK` (`postgres` | `timescale`) and the database dialect.
///
/// # Errors
/// `TimescaleDB` requested on `MySQL`/`SQLite`, or an unusable `MAGICDNS_GATEWAY_TIMESCALE_URL`.
pub fn sink(
    db: &Db,
    kind: &str,
    timescale_url: Option<&str>,
) -> anyhow::Result<Arc<dyn QueryLogSink>> {
    match (db.pg(), kind) {
        (Some(pg), "postgres" | "") => Ok(Arc::new(CopySink {
            copy: pg.clone(),
            notify: pg.clone(),
        })),
        (Some(pg), "timescale") => {
            let url = timescale_url.ok_or_else(|| {
                anyhow::anyhow!(
                    "MAGICDNS_GATEWAY_TIMESCALE_URL is required with the timescale sink"
                )
            })?;
            let copy = sqlx::postgres::PgPoolOptions::new()
                .max_connections(4)
                .connect_lazy(url)?;
            Ok(Arc::new(CopySink {
                copy,
                notify: pg.clone(),
            }))
        }
        (None, "timescale") => {
            anyhow::bail!(
                "the TimescaleDB sink needs the Control Plane on PostgreSQL (docs/16 §8.2)"
            )
        }
        (_, "postgres" | "") => Ok(Arc::new(SqlSink { db: db.clone() })),
        (_, other) => anyhow::bail!("unknown MAGICDNS_GATEWAY_QUERY_LOG_SINK {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tricky() -> QueryLog {
        QueryLog {
            logged_at_us: 0,
            client_ip: vec![192, 0, 2, 1],
            qname: "a\tb\\c.example.".into(),
            qtype: "TXT".into(),
            rcode: "NOERROR".into(),
            protocol: "udp".into(),
            source: "cache".into(),
            latency_us: 42,
            matched_rule: String::new(),
            flags: 1,
            answers: vec![r#"say "hi""#.into(), "a,b".into(), r"back\slash".into()],
            ede_code: Some(18),
        }
    }

    #[test]
    fn copy_rows_are_escaped_and_timestamps_are_utc() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00.000000+00");
        let mut skewed = vec![
            QueryLog {
                logged_at_us: i64::MAX,
                ..QueryLog::default()
            },
            QueryLog {
                logged_at_us: i64::MIN,
                ..QueryLog::default()
            },
            QueryLog {
                logged_at_us: 1_000,
                ..QueryLog::default()
            },
        ];
        assert_eq!(clamp_times(&mut skewed, 1_000), 2);
        assert_eq!(skewed[0].logged_at_us, 1_000);
        assert_eq!(
            timestamp(1_795_429_800_123_456),
            "2026-11-23 10:30:00.123456+00"
        );
        let mut out = String::new();
        row(&mut out, "01NODE", &tricky());
        assert_eq!(
            out,
            "1970-01-01 00:00:00.000000+00\t01NODE\t192.0.2.1\ta\\tb\\\\c.example.\tTXT\tNOERROR\tudp\tcache\t42\t\\N\t1\t{\"say \\\\\"hi\\\\\"\",\"a,b\",\"back\\\\\\\\slash\"}\t18\n"
        );
        // Nodes older than Onda 12: NULL answers and EDE.
        let mut out = String::new();
        row(&mut out, "01NODE", &QueryLog::default());
        assert!(out.ends_with("\t\\N\t\\N\n"), "{out}");
    }

    const QUERY_LOGS_PG: &str = "CREATE TABLE IF NOT EXISTS query_logs (
        logged_at timestamptz NOT NULL, node_id char(26) NOT NULL, client_ip inet NULL,
        qname varchar(255) NOT NULL, qtype varchar(16) NOT NULL, rcode varchar(16) NOT NULL,
        protocol varchar(10) NOT NULL, source varchar(20) NOT NULL, latency_us integer NOT NULL,
        matched_rule varchar(255) NULL, flags smallint NOT NULL DEFAULT 0, answers text[] NULL, ede_code smallint NULL)";

    /// The `QueryLogSink` contract (docs/16 B6): one suite for every store. The answers with quotes,
    /// comma and backslash come back intact.
    async fn contract(sink: &dyn QueryLogSink, read: impl AsyncFnOnce(&str) -> (Vec<String>, i64)) {
        let node = "01CONTRACT".to_owned() + &now_us().to_string()[..16];
        assert_eq!(
            sink.write(&node, &[tricky(), QueryLog::default()])
                .await
                .expect("write"),
            2
        );
        let (answers, ede) = read(&node).await;
        assert_eq!(answers, tricky().answers);
        assert_eq!(ede, 18);
    }

    #[tokio::test]
    async fn sqlite_sink_contract() {
        let db = Db::connect("sqlite::memory:", 1).expect("db");
        let Db::Lite(pool) = &db else { unreachable!() };
        sqlx::query("CREATE TABLE query_logs (logged_at text, node_id text, client_ip text, qname text, qtype text, rcode text, protocol text, source text, latency_us integer, matched_rule text, flags integer, answers text, ede_code integer)")
            .execute(pool)
            .await
            .expect("table");
        let sink = SqlSink { db: db.clone() };
        contract(&sink, async |node| {
            let r: (String, i64) = sqlx::query_as(
                "SELECT answers, ede_code FROM query_logs WHERE node_id = ? AND answers IS NOT NULL",
            )
            .bind(node)
            .fetch_one(pool)
            .await
            .expect("row");
            (serde_json::from_str(&r.0).expect("json"), r.1)
        })
        .await;
    }

    /// Contract test (`MAGICDNS_CONTRACT_TESTS=1`): throwaway databases in `MAGICDNS_TEST_PG_URL` and
    /// `MAGICDNS_TEST_TIMESCALE_URL` (CI runs `postgres:18` and `timescale/timescaledb` containers).
    #[tokio::test]
    async fn postgres_and_timescale_sink_contract() {
        if std::env::var("MAGICDNS_CONTRACT_TESTS").as_deref() != Ok("1") {
            eprintln!("skipped: MAGICDNS_CONTRACT_TESTS != 1");
            return;
        }
        for var in ["MAGICDNS_TEST_PG_URL", "MAGICDNS_TEST_TIMESCALE_URL"] {
            let Ok(url) = std::env::var(var) else {
                eprintln!("skipped: {var} not set");
                continue;
            };
            let pool = PgPool::connect(&url).await.expect("connect");
            sqlx::raw_sql(QUERY_LOGS_PG)
                .execute(&pool)
                .await
                .expect("table");
            if var.contains("TIMESCALE") {
                sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS timescaledb; SELECT create_hypertable('query_logs', by_range('logged_at', INTERVAL '1 day'), if_not_exists => TRUE)")
                    .execute(&pool)
                    .await
                    .expect("hypertable");
            }
            let sink = CopySink {
                copy: pool.clone(),
                notify: pool.clone(),
            };
            contract(&sink, async |node| {
                let r: (String, i32) = sqlx::query_as(
                    "SELECT array_to_json(answers)::text, ede_code::int FROM query_logs WHERE node_id = $1 AND answers IS NOT NULL",
                )
                .bind(node)
                .fetch_one(&pool)
                .await
                .expect("row");
                (serde_json::from_str(&r.0).expect("json"), i64::from(r.1))
            })
            .await;
        }
    }
}
