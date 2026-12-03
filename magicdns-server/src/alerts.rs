//! Node health (docs/16 B1): a sampler every 5 s builds [`NodeMetrics`] (process CPU/RSS/descriptors,
//! QPS v4/v6 over 10 s, p50/p99 over 60 s, drop and block ratios) and every 10 s the local alerts are
//! re-evaluated against the `[alerts]` thresholds. Both are read by the heartbeat and the admin API;
//! nothing here touches the query path (it only reads the relaxed counters).

use std::collections::VecDeque;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use magic_dns_core::store::Store;
use magic_dns_proto::v1::{NodeAlert, NodeMetrics, UpstreamStat};

use crate::config::AlertsConfig;
use crate::stats::{LATENCY, STATS};

static METRICS: LazyLock<ArcSwap<NodeMetrics>> = LazyLock::new(ArcSwap::default);
static ALERTS: LazyLock<ArcSwap<Vec<NodeAlert>>> = LazyLock::new(ArcSwap::default);
static THRESHOLDS: LazyLock<ArcSwap<AlertsConfig>> = LazyLock::new(ArcSwap::default);

/// RRSIGs of served zones are scanned this often (LMDB walk, off the async workers).
const KEY_SCAN: Duration = Duration::from_secs(600);
/// `cache_exhausted` needs the cache this full for this long.
const CACHE_FULL_SECS: i64 = 300;

/// Latest metrics sample.
pub fn metrics() -> NodeMetrics {
    NodeMetrics::clone(&METRICS.load())
}

/// Alerts active now.
pub fn active() -> Vec<NodeAlert> {
    Vec::clone(&ALERTS.load())
}

/// `[alerts]` thresholds (start and `reload`).
pub fn set_thresholds(cfg: &AlertsConfig) {
    THRESHOLDS.store(Arc::new(cfg.clone()));
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// What the sampler reads.
#[derive(Debug)]
pub struct Sources {
    pub store: Arc<Store>,
    pub resolver: Option<Arc<magic_dns_resolver::Resolver>>,
    pub filters: Arc<crate::filter::Filters>,
    pub certs: Option<Arc<crate::tls::Certs>>,
    pub node: Option<Arc<crate::sync::Node>>,
    pub cache_capacity: u64,
    pub io_backend: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    queries: u64,
    ipv4: u64,
    ipv6: u64,
    dropped: u64,
    blocked: u64,
    cpu_ticks: u64,
}

/// One upstream as seen by the resolver.
#[derive(Debug, Clone, Default)]
pub struct UpstreamState {
    pub target: String,
    pub failures: u32,
    pub last_error: String,
}

/// Facts the alerts are derived from (pure input: see [`evaluate`]).
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    pub now: i64,
    /// Registered with a Control Plane (sync alerts only make sense then).
    pub registered: bool,
    pub started: i64,
    /// Unix time of the last successful `CheckState` (0 = never).
    pub last_check: i64,
    pub gateway_failures: u32,
    pub upstreams: Vec<UpstreamState>,
    /// Unix expiry of the DoT/DoH/DoQ certificate, if one is loaded.
    pub cert_not_after: Option<i64>,
    /// Zone and Unix expiry of the RRSIG closest to expiring.
    pub rrsig_expiry: Option<(String, i64)>,
    /// Since when the answer cache is above the exhaustion threshold.
    pub cache_full_since: Option<i64>,
    pub cache_percent: u64,
}

fn alert(kind: &str, severity: &str, subject: &str, message: String) -> NodeAlert {
    NodeAlert {
        kind: kind.into(),
        severity: severity.into(),
        subject: subject.into(),
        message,
        since_unix: 0,
    }
}

/// Active alerts for `i` (docs/16 B1); `since_unix` is filled by the caller.
#[must_use]
pub fn evaluate(i: &Inputs, t: &AlertsConfig) -> Vec<NodeAlert> {
    let mut out = Vec::new();
    if i.registered {
        let reference = if i.last_check == 0 {
            i.started
        } else {
            i.last_check
        };
        let lag = i.now - reference;
        if lag > i64::from(t.sync_lag_secs) {
            out.push(alert(
                "sync_lag",
                "warn",
                "control-plane",
                format!("última sincronização bem-sucedida há {lag} s"),
            ));
        }
        if i.gateway_failures >= 3 {
            out.push(alert(
                "gateway_unreachable",
                "crit",
                "gateway",
                format!(
                    "{} falhas seguidas ao falar com o gateway",
                    i.gateway_failures
                ),
            ));
        }
    }
    let down: Vec<&UpstreamState> = i
        .upstreams
        .iter()
        .filter(|u| u.failures >= t.upstream_failures.max(1))
        .collect();
    if !down.is_empty() {
        let all = down.len() == i.upstreams.len();
        for u in down {
            out.push(alert(
                "upstream_down",
                if all { "crit" } else { "warn" },
                &u.target,
                format!("{} falhas seguidas: {}", u.failures, u.last_error),
            ));
        }
    }
    if let Some(not_after) = i.cert_not_after.filter(|&n| n > 0) {
        let days = (not_after - i.now) / 86_400;
        if days < i64::from(t.cert_expiry_days) {
            out.push(alert(
                "tls_cert_expiring",
                if days < 3 { "crit" } else { "warn" },
                "tls",
                format!("certificado DoT/DoH/DoQ expira em {days} dia(s)"),
            ));
        }
    }
    if let Some((zone, expiry)) = &i.rrsig_expiry {
        let left = expiry - i.now;
        if left < 3 * 86_400 {
            out.push(alert(
                "key_expiring",
                if left <= 0 { "crit" } else { "warn" },
                zone,
                if left <= 0 {
                    "assinatura RRSIG expirada".into()
                } else {
                    format!("assinatura RRSIG expira em {} h", left / 3600)
                },
            ));
        }
    }
    if i.cache_full_since
        .is_some_and(|since| i.now - since >= CACHE_FULL_SECS)
    {
        out.push(alert(
            "cache_exhausted",
            "warn",
            "cache",
            format!("cache de respostas em {}% da capacidade", i.cache_percent),
        ));
    }
    out
}

/// Keeps `since_unix` of alerts that were already active.
fn carry_since(mut fresh: Vec<NodeAlert>, previous: &[NodeAlert], now: i64) -> Vec<NodeAlert> {
    for a in &mut fresh {
        a.since_unix = previous
            .iter()
            .find(|p| p.kind == a.kind && p.subject == a.subject)
            .map_or(now, |p| p.since_unix);
    }
    fresh
}

/// The resolver's upstream health (forwarders it has used).
fn upstream_health(resolver: Option<&magic_dns_resolver::Resolver>) -> Vec<UpstreamState> {
    resolver.map_or_else(Vec::new, |r| {
        r.upstream_health()
            .into_iter()
            .map(|h| UpstreamState {
                target: h.target,
                failures: h.consecutive_failures,
                last_error: h.last_error.unwrap_or_default(),
            })
            .collect()
    })
}

/// Per-forwarder smoothed RTT and health for the heartbeat (docs/16 C36, M-INT upstream list).
fn upstream_stats(resolver: Option<&magic_dns_resolver::Resolver>) -> Vec<UpstreamStat> {
    use magic_dns_resolver::upstream::Target;
    resolver.map_or_else(Vec::new, |r| {
        r.upstream_health()
            .into_iter()
            .map(|h| UpstreamStat {
                protocol: match Target::parse(&h.target) {
                    Ok(Target::Udp(_)) => "udp",
                    Ok(Target::Tcp(_)) => "tcp",
                    Ok(Target::Tls { .. }) => "dot",
                    Ok(Target::Https(_)) => "doh",
                    Ok(Target::Quic { .. }) => "doq",
                    Ok(Target::H3 { .. }) => "doh3",
                    Err(_) => "",
                }
                .into(),
                rtt_us: h
                    .rtt
                    .map_or(0, |d| u32::try_from(d.as_micros()).unwrap_or(u32::MAX)),
                healthy: h.consecutive_failures == 0,
                target: h.target,
            })
            .collect()
    })
}

/// Zone and Unix expiry of the RRSIG closest to expiring among the served zones.
fn earliest_rrsig(store: &Store) -> Option<(String, i64)> {
    let now = now_unix();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // RFC 4034 §3.1.5: mod 2^32
    let now32 = now as u32;
    let mut best: Option<(String, i64)> = None;
    for zone in store.list_zones().ok()? {
        let Ok(Some(sets)) = store.zone_rrsets_in(zone.view, &zone.name) else {
            continue;
        };
        for (_, _, set) in sets.iter().filter(|(_, t, _)| *t == 46) {
            for rdata in &set.rdatas {
                let Some(raw) = rdata.get(8..12) else {
                    continue;
                };
                let expiration = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                #[allow(clippy::cast_possible_wrap)] // wrapping difference is the point
                let left = i64::from(expiration.wrapping_sub(now32) as i32);
                if best.as_ref().is_none_or(|(_, e)| now + left < *e) {
                    best = Some((zone.name.clone(), now + left));
                }
            }
        }
    }
    best
}

/// Process CPU ticks (`USER_HZ` = 100 on Linux), RSS bytes and open descriptors; zeros elsewhere.
fn process() -> (u64, u64, u32) {
    #[cfg(target_os = "linux")]
    {
        let ticks = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|s| {
                // Fields after the parenthesised command name: state is field 3, utime 14, stime 15.
                let rest = s.rsplit_once(')')?.1;
                let f: Vec<&str> = rest.split_whitespace().collect();
                Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
            })
            .unwrap_or(0);
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
                Some(line.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
            })
            .unwrap_or(0);
        let fds = std::fs::read_dir("/proc/self/fd")
            .map_or(0, |d| u32::try_from(d.count()).unwrap_or(u32::MAX));
        (ticks, rss, fds)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0, 0)
    }
}

#[allow(clippy::cast_precision_loss)] // rates for display
fn rate(delta: u64, secs: f64) -> f32 {
    if secs <= 0.0 {
        return 0.0;
    }
    #[allow(clippy::cast_possible_truncation)]
    let r = (delta as f64 / secs) as f32;
    r
}

#[allow(clippy::cast_precision_loss)]
fn percent(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_possible_truncation)]
    let p = (part as f64 * 100.0 / whole as f64) as f32;
    p
}

/// Samples every 5 s and re-evaluates the alerts every 10 s, forever.
#[allow(clippy::too_many_lines)] // one sampling pass: counters, metrics, then alert inputs
pub async fn run(sources: Sources) {
    let started = now_unix();
    let mut samples: VecDeque<Sample> = VecDeque::with_capacity(16);
    let mut latency: VecDeque<(Instant, Vec<u64>)> = VecDeque::with_capacity(16);
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    let mut tick = 0u64;
    let mut cache_full_since = None;
    let mut rrsig: Option<(String, i64)> = None;
    let mut last_scan: Option<Instant> = None;
    loop {
        ticker.tick().await;
        tick += 1;
        let (cpu_ticks, rss, fds) = process();
        let c = STATS.snapshot();
        let now = Instant::now();
        let sample = Sample {
            at: now,
            queries: c.queries,
            ipv4: c.ipv4,
            ipv6: c.ipv6,
            dropped: c.dropped,
            blocked: sources.filters.blocked.load(Relaxed),
            cpu_ticks,
        };
        samples.push_back(sample);
        while samples.len() > 3 {
            samples.pop_front(); // 10 s window at 5 s ticks
        }
        latency.push_back((now, LATENCY.snapshot()));
        while latency
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > Duration::from_secs(61))
        {
            latency.pop_front();
        }
        let first = samples.front().copied().unwrap_or(sample);
        let secs = now.duration_since(first.at).as_secs_f64();
        let window: Vec<u64> = match (latency.front(), latency.back()) {
            (Some((_, old)), Some((_, new))) if latency.len() > 1 => new
                .iter()
                .zip(old)
                .map(|(n, o)| n.saturating_sub(*o))
                .collect(),
            (_, Some((_, new))) => new.clone(),
            _ => Vec::new(),
        };
        let queries = sample.queries.saturating_sub(first.queries);
        let cache_len = sources.resolver.as_ref().map_or(0, |r| r.cache().len());
        METRICS.store(Arc::new(NodeMetrics {
            // USER_HZ = 100 ticks/s, so ticks per second = % of one core.
            cpu_percent: rate(sample.cpu_ticks.saturating_sub(first.cpu_ticks), secs),
            rss_bytes: rss,
            open_sockets: fds,
            qps: rate(queries, secs),
            qps_ipv4: rate(sample.ipv4.saturating_sub(first.ipv4), secs),
            qps_ipv6: rate(sample.ipv6.saturating_sub(first.ipv6), secs),
            latency_p50_us: crate::stats::quantile(&window, 0.50),
            latency_p99_us: crate::stats::quantile(&window, 0.99),
            drop_percent: percent(sample.dropped.saturating_sub(first.dropped), queries),
            io_backend: sources.io_backend.into(),
            cache_capacity: sources.cache_capacity,
            blocked_percent: percent(sample.blocked.saturating_sub(first.blocked), queries),
            rrl_limited: c.rrl_limited,
            dnssec_bogus: c.dnssec_bogus,
            refused: c.refused,
            uptime_secs: u64::try_from(now_unix() - started).unwrap_or(0),
            upstreams: upstream_stats(sources.resolver.as_deref()),
        }));

        let thresholds = THRESHOLDS.load();
        let cache_percent = (cache_len * 100)
            .checked_div(sources.cache_capacity)
            .unwrap_or(0);
        let unix = now_unix();
        cache_full_since = (sources.cache_capacity > 0
            && cache_percent >= u64::from(thresholds.cache_exhaustion_percent))
        .then(|| cache_full_since.unwrap_or(unix));
        if tick % 2 != 0 {
            continue;
        }
        if last_scan.is_none_or(|at| at.elapsed() >= KEY_SCAN) {
            last_scan = Some(Instant::now());
            let store = Arc::clone(&sources.store);
            rrsig = tokio::task::spawn_blocking(move || earliest_rrsig(&store))
                .await
                .ok()
                .flatten();
        }
        let inputs = Inputs {
            now: unix,
            registered: sources.node.is_some(),
            started,
            last_check: sources.node.as_ref().map_or(0, |n| n.last_check()),
            gateway_failures: sources.node.as_ref().map_or(0, |n| n.gateway_failures()),
            upstreams: upstream_health(sources.resolver.as_deref()),
            cert_not_after: sources.certs.as_ref().map(|c| c.not_after.load(Relaxed)),
            rrsig_expiry: rrsig.clone(),
            cache_full_since,
            cache_percent,
        };
        let fresh = carry_since(evaluate(&inputs, &thresholds), &ALERTS.load(), unix);
        for a in fresh.iter().filter(|a| {
            !ALERTS
                .load()
                .iter()
                .any(|p| p.kind == a.kind && p.subject == a.subject)
        }) {
            tracing::warn!(kind = %a.kind, severity = %a.severity, subject = %a.subject, "{}", a.message);
        }
        ALERTS.store(Arc::new(fresh));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(alerts: &[NodeAlert]) -> Vec<(&str, &str)> {
        alerts
            .iter()
            .map(|a| (a.kind.as_str(), a.severity.as_str()))
            .collect()
    }

    #[test]
    fn thresholds_decide_each_alert() {
        let t = AlertsConfig::default();
        let now = 1_000_000;
        let healthy = Inputs {
            now,
            registered: true,
            started: now - 1000,
            last_check: now - 10,
            cert_not_after: Some(now + 30 * 86_400),
            rrsig_expiry: Some(("corp.test.".into(), now + 10 * 86_400)),
            upstreams: vec![UpstreamState {
                target: "9.9.9.9".into(),
                failures: 2,
                ..UpstreamState::default()
            }],
            ..Inputs::default()
        };
        assert_eq!(evaluate(&healthy, &t), Vec::new());

        let bad = Inputs {
            last_check: now - 61,
            gateway_failures: 3,
            cert_not_after: Some(now + 2 * 86_400),
            rrsig_expiry: Some(("corp.test.".into(), now - 1)),
            upstreams: vec![
                UpstreamState {
                    target: "9.9.9.9".into(),
                    failures: 3,
                    ..UpstreamState::default()
                },
                UpstreamState {
                    target: "1.1.1.1".into(),
                    failures: 0,
                    ..UpstreamState::default()
                },
            ],
            cache_full_since: Some(now - 300),
            cache_percent: 97,
            ..healthy.clone()
        };
        assert_eq!(
            kinds(&evaluate(&bad, &t)),
            vec![
                ("sync_lag", "warn"),
                ("gateway_unreachable", "crit"),
                ("upstream_down", "warn"),
                ("tls_cert_expiring", "crit"),
                ("key_expiring", "crit"),
                ("cache_exhausted", "warn"),
            ]
        );

        // Every upstream down = crit; an unregistered node has no sync alerts.
        let all_down = Inputs {
            registered: false,
            upstreams: vec![UpstreamState {
                target: "9.9.9.9".into(),
                failures: 5,
                ..UpstreamState::default()
            }],
            ..healthy
        };
        assert_eq!(
            kinds(&evaluate(&all_down, &t)),
            vec![("upstream_down", "crit")]
        );
    }

    #[test]
    fn since_survives_reevaluation() {
        let previous = vec![NodeAlert {
            kind: "sync_lag".into(),
            subject: "control-plane".into(),
            since_unix: 42,
            ..NodeAlert::default()
        }];
        let fresh = vec![
            alert("sync_lag", "warn", "control-plane", String::new()),
            alert("cache_exhausted", "warn", "cache", String::new()),
        ];
        let merged = carry_since(fresh, &previous, 100);
        assert_eq!((merged[0].since_unix, merged[1].since_unix), (42, 100));
    }
}
