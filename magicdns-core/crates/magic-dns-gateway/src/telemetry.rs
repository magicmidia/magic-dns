//! Query log ingest (docs/11 §3): `TelemetryService.PushQueryLogs` → `COPY query_logs` → `pg_notify`.
//! Storage sits behind [`QueryLogSink`] so ClickHouse/Timescale can replace `PostgreSQL` (docs/11 §9).

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use deadpool_postgres::Pool;
use futures_util::SinkExt;
use magic_dns_proto::v1::telemetry_service_server::TelemetryService;
use magic_dns_proto::v1::{PushQueryLogsResponse, QueryLog, QueryLogBatch};
use tonic::{Request, Response, Status};

use crate::services::{Gateway, internal};

/// Destination of query log batches.
#[tonic::async_trait]
pub trait QueryLogSink: std::fmt::Debug + Send + Sync {
    /// Stores the batch; returns how many rows were written.
    async fn write(&self, node_id: &str, logs: &[QueryLog]) -> anyhow::Result<u64>;
}

/// Default sink: partitioned `query_logs` in `PostgreSQL` (the gateway role may only `INSERT` there).
#[derive(Debug, Clone)]
pub struct PostgresSink {
    pub pool: Pool,
}

const COLUMNS: &str = "logged_at, node_id, client_ip, qname, qtype, rcode, protocol, source, latency_us, matched_rule, flags";

#[tonic::async_trait]
impl QueryLogSink for PostgresSink {
    async fn write(&self, node_id: &str, logs: &[QueryLog]) -> anyhow::Result<u64> {
        let client = self.pool.get().await?;
        let mut text = String::with_capacity(logs.len() * 128);
        for log in logs {
            row(&mut text, node_id, log);
        }
        let sink = client
            .copy_in::<_, Bytes>(&format!("COPY query_logs ({COLUMNS}) FROM STDIN"))
            .await?;
        futures_util::pin_mut!(sink);
        sink.send(Bytes::from(text)).await?;
        let written = sink.finish().await?;
        if let Some(until) = logs.iter().map(|l| l.logged_at_us).max() {
            let payload = serde_json::json!({ "node_id": node_id, "count": written, "until": timestamp(until) });
            client
                .execute(
                    "SELECT pg_notify('magicdns_query_logs', $1)",
                    &[&payload.to_string()],
                )
                .await?;
        }
        Ok(written)
    }
}

/// One line of `COPY ... FROM STDIN` text format.
fn row(out: &mut String, node_id: &str, log: &QueryLog) {
    let ip = match log.client_ip.len() {
        4 => <[u8; 4]>::try_from(log.client_ip.as_slice())
            .ok()
            .map(IpAddr::from),
        16 => <[u8; 16]>::try_from(log.client_ip.as_slice())
            .ok()
            .map(IpAddr::from),
        _ => None,
    };
    let fields = [
        Some(timestamp(log.logged_at_us)),
        Some(node_id.to_owned()),
        ip.map(|ip| ip.to_canonical().to_string()),
        Some(truncate(&log.qname, 255)),
        Some(truncate(&log.qtype, 16)),
        Some(truncate(&log.rcode, 16)),
        Some(truncate(&log.protocol, 10)),
        Some(truncate(&log.source, 20)),
        Some(log.latency_us.min(i32::MAX as u32).to_string()),
        (!log.matched_rule.is_empty()).then(|| truncate(&log.matched_rule, 255)),
        Some((log.flags & 0x7FFF).to_string()),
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

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn escape(out: &mut String, value: &str) {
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
fn timestamp(us: i64) -> String {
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
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{micros:06}+00",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    out
}

/// Node clocks are not trusted beyond this: future-dated rows would skew every "last N minutes" view,
/// and absurd values would fail the whole `COPY`.
const MAX_SKEW_US: i64 = 5 * 60 * 1_000_000;

fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// Clamps timestamps further than `MAX_SKEW_US` from `now` to `now`; returns how many moved.
fn clamp_times(logs: &mut [QueryLog], now: i64) -> usize {
    let mut moved = 0;
    for log in logs
        .iter_mut()
        .filter(|l| l.logged_at_us.abs_diff(now) > MAX_SKEW_US.unsigned_abs())
    {
        log.logged_at_us = now;
        moved += 1;
    }
    moved
}

/// Bounds a batch so a misbehaving node cannot make the gateway buffer gigabytes.
const MAX_BATCH: usize = 10_000;

#[tonic::async_trait]
impl TelemetryService for Gateway {
    async fn push_query_logs(
        &self,
        request: Request<QueryLogBatch>,
    ) -> Result<Response<PushQueryLogsResponse>, Status> {
        let node = self.authorize(&request).await?;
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
        _request: Request<magic_dns_proto::v1::NodeLogBatch>,
    ) -> Result<Response<magic_dns_proto::v1::PushNodeLogsResponse>, Status> {
        Err(Status::unimplemented("PushNodeLogs: Onda 12 (B12)"))
    }
}

/// Helper so `main` can build the default sink.
#[must_use]
pub fn postgres(pool: Pool) -> Arc<dyn QueryLogSink> {
    Arc::new(PostgresSink { pool })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let log = QueryLog {
            logged_at_us: 0,
            client_ip: vec![192, 0, 2, 1],
            qname: "a\tb\\c.example.".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            protocol: "udp".into(),
            source: "cache".into(),
            latency_us: 42,
            matched_rule: String::new(),
            flags: 1,
            ..QueryLog::default()
        };
        let mut out = String::new();
        row(&mut out, "01NODE", &log);
        assert_eq!(
            out,
            "1970-01-01 00:00:00.000000+00\t01NODE\t192.0.2.1\ta\\tb\\\\c.example.\tA\tNOERROR\tudp\tcache\t42\t\\N\t1\n"
        );
    }
}
