//! Prometheus text exposition (`GET /metrics`, format 0.0.4; docs/11 §7). A minimal HTTP/1.1
//! responder: one short-lived request per connection, bounded read, no body parsing.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::filter::Filters;
use crate::stats::STATS;
use crate::telemetry::Telemetry;

#[derive(Debug, Clone)]
pub struct Sources {
    pub store: Arc<magic_dns_core::store::Store>,
    pub resolver: Option<Arc<magic_dns_resolver::Resolver>>,
    pub filters: Arc<Filters>,
    pub telemetry: Option<Arc<Telemetry>>,
    pub rrl: Option<Arc<crate::rrl::Rrl>>,
    pub started: Instant,
}

/// Serves `/metrics` until the process exits.
///
/// # Errors
/// Bind failure.
pub async fn serve(addr: SocketAddr, sources: Sources) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("metrics bind {addr}"))?;
    tracing::info!(%addr, "metrics listening");
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let sources = sources.clone();
        tokio::spawn(async move {
            let mut request = [0u8; 1024];
            let read =
                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut request)).await;
            let Ok(Ok(n)) = read else { return };
            let (status, body) = if request[..n].starts_with(b"GET /metrics ") {
                ("200 OK", render(&sources))
            } else {
                ("404 Not Found", String::from("not found\n"))
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

#[allow(clippy::too_many_lines)] // one flat block per metric
fn render(s: &Sources) -> String {
    let c = STATS.snapshot();
    let mut out = String::with_capacity(2048);
    let mut metric = |name: &str, kind: &str, help: &str, samples: &[(&str, u64)]| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, value) in samples {
            let _ = writeln!(out, "{name}{labels} {value}");
        }
    };
    metric(
        "magicdns_queries_total",
        "counter",
        "Queries answered, by transport.",
        &[
            ("{transport=\"udp\"}", c.udp),
            ("{transport=\"tcp\"}", c.tcp),
        ],
    );
    metric(
        "magicdns_responses_total",
        "counter",
        "Responses by RCODE.",
        &[
            ("{rcode=\"NOERROR\"}", c.noerror),
            ("{rcode=\"NXDOMAIN\"}", c.nxdomain),
            ("{rcode=\"SERVFAIL\"}", c.servfail),
            ("{rcode=\"REFUSED\"}", c.refused),
            ("{rcode=\"FORMERR\"}", c.formerr),
            ("{rcode=\"other\"}", c.other_rcode),
        ],
    );
    metric(
        "magicdns_dropped_total",
        "counter",
        "Packets dropped without answer.",
        &[("", c.dropped)],
    );
    metric(
        "magicdns_cache_hits_total",
        "counter",
        "Recursive answers served from the cache.",
        &[("", c.cache_hits)],
    );
    metric(
        "magicdns_cache_misses_total",
        "counter",
        "Recursive queries sent upstream.",
        &[("", c.cache_misses)],
    );
    metric(
        "magicdns_cache_entries",
        "gauge",
        "Entries in the L1 answer cache.",
        &[("", s.resolver.as_ref().map_or(0, |r| r.cache().len()))],
    );
    metric(
        "magicdns_filter_blocked_total",
        "counter",
        "Queries blocked by filtering.",
        &[("", s.filters.blocked.load(Relaxed))],
    );
    metric(
        "magicdns_filter_rewritten_total",
        "counter",
        "Safe Search rewrites.",
        &[("", s.filters.rewritten.load(Relaxed))],
    );
    metric(
        "magicdns_telemetry_dropped_total",
        "counter",
        "Query log events dropped (queue full or gateway unreachable).",
        &[(
            "",
            s.telemetry
                .as_ref()
                .map_or(0, |t| t.dropped_total.load(Relaxed)),
        )],
    );
    metric(
        "magicdns_zones",
        "gauge",
        "Zones served by this node.",
        &[("", s.store.zone_serials().map_or(0, |z| z.len() as u64))],
    );
    metric(
        "magicdns_rrl_dropped_total",
        "counter",
        "UDP responses dropped by rate limiting.",
        &[("", s.rrl.as_ref().map_or(0, |r| r.dropped.load(Relaxed)))],
    );
    metric(
        "magicdns_rrl_slipped_total",
        "counter",
        "UDP responses sent truncated (TC=1) by rate limiting.",
        &[("", s.rrl.as_ref().map_or(0, |r| r.slipped.load(Relaxed)))],
    );
    metric(
        "magicdns_uptime_seconds",
        "gauge",
        "Seconds since start.",
        &[("", s.started.elapsed().as_secs())],
    );
    let version = format!("{{version=\"{}\"}}", env!("CARGO_PKG_VERSION"));
    metric(
        "magicdns_build_info",
        "gauge",
        "Build information.",
        &[(version.as_str(), 1)],
    );
    out
}
