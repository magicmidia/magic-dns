//! Daemon logs shipped to the Control Plane (`TelemetryService.PushNodeLogs`, docs/16 B12) and the
//! zone transfer register (`target = "xfr"`).
//!
//! A `tracing` layer (and [`node_log`]/[`xfr_event`]) copies entries at or above
//! `logging.system_log_level` into a bounded drop-oldest queue (4,096, at most 200 lines/s); a task
//! ships batches of up to 500 every 2 s. Nothing ever waits on the gateway: when it is down the
//! entries are dropped and counted in `NodeLogBatch.dropped`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_queue::ArrayQueue;
use magic_dns_proto::v1::telemetry_service_client::TelemetryServiceClient;
use magic_dns_proto::v1::{NodeLogBatch, NodeLogEntry};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::Targets;

use crate::sync::Node;

const QUEUE: usize = 4_096;
const BATCH: usize = 500;
const MAX_PER_SEC: u32 = 200;

static ENTRIES: LazyLock<ArrayQueue<NodeLogEntry>> = LazyLock::new(|| ArrayQueue::new(QUEUE));
static ENABLED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static WINDOW: AtomicU64 = AtomicU64::new(0);
static IN_WINDOW: AtomicU32 = AtomicU32::new(0);

/// `[telemetry] system_logs` (and the node being registered): off = nothing is queued.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Relaxed);
}

fn rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "debug" => 0,
        "notice" => 2,
        "warn" | "warning" => 3,
        "error" => 4,
        _ => 1, // info
    }
}

fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// Queues one entry if it passes the level, the switch and the rate cap.
fn push(entry: NodeLogEntry) {
    if !ENABLED.load(Relaxed)
        || rank(&entry.level) < rank(&crate::runtime::current().logging.system_log_level)
    {
        return;
    }
    let second = u64::try_from(entry.logged_at_us / 1_000_000).unwrap_or(0);
    if WINDOW.swap(second, Relaxed) != second {
        IN_WINDOW.store(0, Relaxed);
    }
    if IN_WINDOW.fetch_add(1, Relaxed) >= MAX_PER_SEC || ENTRIES.force_push(entry).is_some() {
        DROPPED.fetch_add(1, Relaxed);
    }
}

/// One AXFR/IXFR/NOTIFY/UPDATE event. `kind`: `axfr` | `ixfr` | `notify` | `update` | `sync` | `nats`;
/// `status`: `ok` | `running` | `refused` | `failed` | `noop`.
#[allow(dead_code)] // called by workstream A (A2/A12) during Onda 12
pub fn xfr_event(
    zone: &str,
    kind: &str,
    peer: &str,
    from_serial: u32,
    to_serial: u32,
    duration_ms: u64,
    status: &str,
) {
    let fields = HashMap::from([
        ("zone".to_string(), zone.to_string()),
        ("kind".to_string(), kind.to_string()),
        ("peer".to_string(), peer.to_string()),
        ("from_serial".to_string(), from_serial.to_string()),
        ("to_serial".to_string(), to_serial.to_string()),
        ("duration_ms".to_string(), duration_ms.to_string()),
        ("status".to_string(), status.to_string()),
    ]);
    push(NodeLogEntry {
        logged_at_us: now_us(),
        level: if matches!(status, "failed" | "refused") {
            "WARN"
        } else {
            "INFO"
        }
        .into(),
        target: "xfr".into(),
        message: format!("{kind} {zone} {from_serial}→{to_serial} {status}"),
        fields,
    });
}

/// One daemon log line. `level`: `DEBUG` | `INFO` | `NOTICE` | `WARN` | `ERROR`; `target`: module
/// (`xfr`, `sync`, `resolver`…).
#[allow(dead_code)] // called by workstream A during Onda 12
pub fn node_log(level: &str, target: &str, message: &str) {
    push(NodeLogEntry {
        logged_at_us: now_us(),
        level: level.to_ascii_uppercase(),
        target: target.into(),
        message: message.into(),
        fields: HashMap::new(),
    });
}

#[derive(Default)]
struct Fields {
    message: String,
    fields: HashMap<String, String>,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.message);
        } else {
            self.fields.insert(field.name().into(), value.into());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields
                .insert(field.name().into(), format!("{value:?}"));
        }
    }
}

/// The `tracing` layer feeding the queue.
#[derive(Debug, Clone, Copy)]
pub struct Shipper;

impl<S: tracing::Subscriber> Layer<S> for Shipper {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if !ENABLED.load(Relaxed) {
            return;
        }
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => "ERROR",
            tracing::Level::WARN => "WARN",
            tracing::Level::INFO => "INFO",
            tracing::Level::DEBUG => "DEBUG",
            tracing::Level::TRACE => return,
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let target = meta.target();
        push(NodeLogEntry {
            logged_at_us: now_us(),
            level: level.into(),
            target: target
                .strip_prefix("magic_dnsd::")
                .unwrap_or(if target == "magic_dnsd" {
                    "daemon"
                } else {
                    target
                })
                .into(),
            message: fields.message,
            fields: fields.fields,
        });
    }
}

/// The layer, restricted to the daemon's own events (dependencies' debug noise never reaches it).
pub fn layer<S>() -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    Shipper.with_filter(Targets::new().with_target("magic_dnsd", tracing::Level::DEBUG))
}

/// Ships the queue every 2 s, forever.
pub async fn run(node: Arc<Node>) {
    let mut client: Option<TelemetryServiceClient<tonic::transport::Channel>> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        while !ENTRIES.is_empty() {
            let entries: Vec<NodeLogEntry> =
                std::iter::from_fn(|| ENTRIES.pop()).take(BATCH).collect();
            let count = entries.len() as u64;
            let batch = NodeLogBatch {
                entries,
                dropped: DROPPED.swap(0, Relaxed),
            };
            let dropped = batch.dropped;
            let shipped = tokio::time::timeout(Duration::from_secs(5), async {
                if client.is_none() {
                    client = Some(TelemetryServiceClient::new(node.channel().await?));
                }
                if let Some(c) = &mut client {
                    c.push_node_logs(batch).await?;
                }
                anyhow::Ok(())
            })
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("gateway timeout")));
            if shipped.is_err() {
                client = None;
                DROPPED.fetch_add(count + dropped, Relaxed);
                break; // next round in 2 s; the queue keeps dropping the oldest meanwhile
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_rank_like_syslog() {
        assert!(rank("ERROR") > rank("warn"));
        assert!(rank("WARN") > rank("notice"));
        assert!(rank("NOTICE") > rank("info"));
        assert!(rank("INFO") > rank("debug"));
    }
}
