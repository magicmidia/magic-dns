//! Node configuration layering (docs/16 B3/B7): the [`Runtime`] in force is the TOML snapshot overlaid
//! by the Control Plane's `NodeConfig` (a section present replaces the TOML section whole).
//!
//! - start: TOML + the last `NodeConfig` cached in LMDB (`control_plane_cached`), so a node restarted
//!   with the Control Plane down keeps its remote settings (ADR-002);
//! - `CheckState.config_revision` differs from the applied one → `GetNodeConfig` → validate → cache →
//!   swap (`control_plane`); an invalid revision is rejected whole and the previous one keeps serving;
//! - `reload`/SIGHUP re-reads the TOML and recomposes with the cached `NodeConfig`;
//! - `[sync] remote_config = false` → TOML only.
//!
//! The DoT/DoH/DoQ listeners follow the `listen` section: [`Listeners`] opens and closes them by difference.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use arc_swap::{ArcSwap, ArcSwapOption};
use magic_dns_core::store::Store;
use magic_dns_proto::v1::sync_service_client::SyncServiceClient;
use magic_dns_proto::v1::{GetNodeConfigRequest, ListenSettings, NodeConfig, ReloadResponse};
use prost::Message as _;
use tonic::transport::Channel;

use crate::config::Config;
use crate::runtime::{self, Runtime};

/// LMDB node-local blob with the last applied `NodeConfig` (protobuf bytes).
const CACHE_KEY: &str = "node_config";

/// The TOML part of the runtime (replaced by `reload`).
static BASE: LazyLock<ArcSwap<Runtime>> = LazyLock::new(ArcSwap::default);
/// The `NodeConfig` in force (`None` = TOML only).
static REMOTE: ArcSwapOption<NodeConfig> = ArcSwapOption::const_empty();
static ENABLED: AtomicBool = AtomicBool::new(false);
/// Last revision rejected as invalid (not fetched again until the Control Plane moves on).
static REJECTED: AtomicU64 = AtomicU64::new(0);
/// 0 = toml, 1 = `control_plane_cached`, 2 = `control_plane`.
static SOURCE: AtomicU8 = AtomicU8::new(0);
static LISTENERS: OnceLock<Listeners> = OnceLock::new();

/// `StatusResponse.config_source`.
pub fn source() -> &'static str {
    match SOURCE.load(Relaxed) {
        1 => "control_plane_cached",
        2 => "control_plane",
        _ => "toml",
    }
}

/// `NodeConfig` revision in force (0 = TOML only), for the heartbeat and `status`.
pub fn applied_revision() -> u64 {
    REMOTE.load().as_ref().map_or(0, |c| c.revision)
}

/// docs/16 C36: id of the certificate `transport` serves, chosen by the Control Plane (`None` = the
/// node's default certificate).
pub fn tls_certificate(transport: &str) -> Option<String> {
    REMOTE
        .load()
        .as_ref()?
        .tls_certificates
        .get(transport)
        .cloned()
}

/// The TOML sections overlaid by the sections present in `remote`.
#[must_use]
pub fn overlay(base: &Runtime, remote: &NodeConfig) -> Runtime {
    fn replace<T: Clone>(slot: &mut T, section: Option<&T>) {
        if let Some(s) = section {
            *slot = s.clone();
        }
    }
    let mut rt = base.clone();
    rt.config_revision = remote.revision;
    replace(&mut rt.acl, remote.acl.as_ref());
    replace(&mut rt.rrl, remote.rrl.as_ref());
    replace(&mut rt.recursion, remote.recursion.as_ref());
    replace(&mut rt.listen, remote.listen.as_ref());
    replace(&mut rt.hardening, remote.hardening.as_ref());
    replace(&mut rt.edns, remote.edns.as_ref());
    replace(&mut rt.logging, remote.logging.as_ref());
    replace(&mut rt.transfer, remote.transfer.as_ref());
    rt
}

/// Checks every value the data plane will use (CIDRs, ranges, listen addresses, upstreams).
///
/// # Errors
/// The first invalid value, as `section.key: reason`.
pub fn validate(rt: &Runtime) -> Result<(), String> {
    let cidrs = |key: &str, list: &[String]| {
        list.iter().try_for_each(|c| {
            magic_dns_filter::Cidr::parse(c)
                .map(drop)
                .map_err(|e| format!("{key}: {c}: {e}"))
        })
    };
    let one_of = |key: &str, value: &str, allowed: &[&str]| {
        if allowed.contains(&value) {
            Ok(())
        } else {
            Err(format!(
                "{key}: {value:?} (expected {})",
                allowed.join(" | ")
            ))
        }
    };
    let range = |key: &str, value: u32, min: u32, max: u32| {
        if (min..=max).contains(&value) {
            Ok(())
        } else {
            Err(format!("{key}: {value} (expected {min}–{max})"))
        }
    };
    cidrs("acl.allow", &rt.acl.allow)?;
    cidrs("acl.deny", &rt.acl.deny)?;
    cidrs("rrl.exempt", &rt.rrl.exempt)?;
    range("rrl.v4_prefix", rt.rrl.v4_prefix, 0, 32)?;
    range("rrl.v6_prefix", rt.rrl.v6_prefix, 0, 128)?;
    let r = &rt.recursion;
    cidrs("recursion.allow", &r.allow)?;
    one_of(
        "recursion.mode",
        &r.mode,
        &["recursive", "forward_first", "forward_only"],
    )?;
    one_of(
        "recursion.address_family",
        &r.address_family,
        &["auto", "ipv4", "ipv6"],
    )?;
    range("recursion.prefetch_percent", r.prefetch_percent, 50, 99)?;
    if r.cache_min_ttl > r.cache_max_ttl {
        return Err("recursion.cache_min_ttl: above cache_max_ttl".into());
    }
    for u in &r.upstreams {
        magic_dns_resolver::upstream::Target::parse(&u.target)
            .map_err(|e| format!("recursion.upstreams: {}: {e}", u.target))?;
    }
    if !r.dns64_prefix.is_empty() {
        r.dns64_prefix
            .parse::<std::net::Ipv6Addr>()
            .map_err(|e| format!("recursion.dns64_prefix: {e}"))?;
    }
    let l = &rt.listen;
    for (key, list) in [
        ("listen.dot", &l.dot),
        ("listen.doh", &l.doh),
        ("listen.doq", &l.doq),
    ] {
        for a in list {
            a.parse::<SocketAddr>()
                .map_err(|e| format!("{key}: {a}: {e}"))?;
        }
    }
    if !l.doh_path.starts_with('/') {
        return Err(format!(
            "listen.doh_path: {:?} must start with /",
            l.doh_path
        ));
    }
    one_of(
        "listen.tls_min_version",
        &l.tls_min_version,
        &["1.2", "1.3"],
    )?;
    cidrs("listen.doh_trusted_proxies", &l.doh_trusted_proxies)?;
    range("edns.udp_payload_size", rt.edns.udp_payload_size, 512, 4096)?;
    one_of(
        "logging.query_log_level",
        &rt.logging.query_log_level,
        &["all", "errors_and_blocks", "off"],
    )?;
    range("logging.sample_percent", rt.logging.sample_percent, 1, 100)?;
    one_of(
        "logging.system_log_level",
        &rt.logging.system_log_level,
        &["debug", "info", "notice", "warn", "error"],
    )?;
    range(
        "transfer.max_concurrent",
        rt.transfer.max_concurrent,
        1,
        10_000,
    )?;
    range("transfer.timeout_secs", rt.transfer.timeout_secs, 1, 86_400)?;
    Ok(())
}

/// Composes and swaps the runtime, then follows the listeners.
fn install() {
    let rt = match REMOTE.load().as_deref() {
        Some(remote) => overlay(&BASE.load(), remote),
        None => Runtime::clone(&BASE.load()),
    };
    if let Some(listeners) = LISTENERS.get() {
        listeners.reconcile(&rt.listen);
    }
    runtime::install(rt);
    crate::tls::CHANGED.notify_one(); // the per-transport certificates may have moved
}

/// Start: TOML plus the cached `NodeConfig` (if remote config is on and the cache is still valid).
///
/// # Errors
/// The TOML sections are invalid.
pub fn init(base: Runtime, store: &Store, enabled: bool) -> anyhow::Result<()> {
    validate(&base).map_err(|e| anyhow::anyhow!("invalid configuration: {e}"))?;
    ENABLED.store(enabled, Relaxed);
    let cached = enabled
        .then(|| store.local_blob(CACHE_KEY).ok().flatten())
        .flatten()
        .and_then(|bytes| NodeConfig::decode(bytes.as_slice()).ok())
        .filter(|remote| match validate(&overlay(&base, remote)) {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(revision = remote.revision, error = %e, "cached node config ignored");
                false
            }
        });
    if let Some(remote) = &cached {
        tracing::info!(
            revision = remote.revision,
            "node config from the local cache (Control Plane)"
        );
        SOURCE.store(1, Relaxed);
    }
    REMOTE.store(cached.map(Arc::new));
    BASE.store(Arc::new(base));
    install();
    Ok(())
}

/// Brings the node to the Control Plane's `revision` (from `CheckState`); 0 = back to the TOML.
pub async fn sync(
    client: &mut SyncServiceClient<Channel>,
    store: &Arc<Store>,
    node_id: &str,
    revision: u64,
) {
    if !ENABLED.load(Relaxed) {
        return;
    }
    if revision == applied_revision() {
        if revision != 0 {
            SOURCE.store(2, Relaxed); // the cached copy is confirmed current
        }
        return;
    }
    if revision == 0 {
        tracing::info!("node config removed by the Control Plane; using the TOML");
        let _ = store.set_local_blob(CACHE_KEY, None);
        REMOTE.store(None);
        SOURCE.store(0, Relaxed);
        install();
        return;
    }
    if revision == REJECTED.load(Relaxed) {
        return;
    }
    let remote = match client
        .get_node_config(GetNodeConfigRequest {
            node_id: node_id.into(),
        })
        .await
    {
        Ok(r) => r.into_inner(),
        Err(e) => {
            tracing::warn!(revision, error = %e, "node config fetch failed; will retry");
            return;
        }
    };
    if let Err(e) = validate(&overlay(&BASE.load(), &remote)) {
        tracing::error!(revision = remote.revision, error = %e, "node config rejected; keeping the previous one");
        REJECTED.store(remote.revision.max(revision), Relaxed);
        return;
    }
    let bytes = remote.encode_to_vec();
    let store = Arc::clone(store);
    let persisted =
        tokio::task::spawn_blocking(move || store.set_local_blob(CACHE_KEY, Some(&bytes))).await;
    if !matches!(persisted, Ok(Ok(()))) {
        tracing::warn!("node config not cached locally; applied for this run only");
    }
    tracing::info!(revision = remote.revision, "node config applied");
    REMOTE.store(Some(Arc::new(remote)));
    SOURCE.store(2, Relaxed);
    install();
}

// ------------------------------------------------------------------------------------------- listeners

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Transport {
    Dot,
    Doh,
    DohH3,
    Doq,
}

/// Encrypted listeners opened and closed as the `listen` section changes. A bind failure disables that
/// listener only (logged): plain DNS never goes down with it.
#[derive(Debug)]
pub struct Listeners {
    engine: Arc<crate::server::Engine>,
    certs: Option<Arc<crate::tls::Certs>>,
    running: Mutex<HashMap<(Transport, SocketAddr, String), tokio::task::AbortHandle>>,
}

/// Starts the listeners of the runtime in force; later swaps follow automatically.
pub fn start_listeners(engine: Arc<crate::server::Engine>, certs: Option<Arc<crate::tls::Certs>>) {
    let listeners = LISTENERS.get_or_init(|| Listeners {
        engine,
        certs,
        running: Mutex::new(HashMap::new()),
    });
    listeners.reconcile(&runtime::current().listen);
}

impl Listeners {
    fn reconcile(&self, listen: &ListenSettings) {
        let addrs = |list: &[String]| -> Vec<SocketAddr> {
            list.iter().filter_map(|a| a.parse().ok()).collect()
        };
        let path = listen.doh_path.trim_end_matches('/').to_string();
        let mut wanted = Vec::new();
        wanted.extend(
            addrs(&listen.dot)
                .into_iter()
                .map(|a| (Transport::Dot, a, String::new())),
        );
        for a in addrs(&listen.doh) {
            wanted.push((Transport::Doh, a, path.clone()));
            if listen.doh_http3 {
                wanted.push((Transport::DohH3, a, path.clone()));
            }
        }
        wanted.extend(
            addrs(&listen.doq)
                .into_iter()
                .map(|a| (Transport::Doq, a, String::new())),
        );
        let Ok(mut running) = self.running.lock() else {
            return;
        };
        running.retain(|key, task| {
            let keep = wanted.contains(key);
            if !keep {
                tracing::info!(transport = ?key.0, addr = %key.1, "listener closed");
                task.abort();
            }
            keep
        });
        let Some(certs) = &self.certs else {
            if !wanted.is_empty() {
                tracing::error!(
                    "DoT/DoH/DoQ requested but no TLS certificate is configured ([tls])"
                );
            }
            return;
        };
        for key in wanted {
            if running.contains_key(&key) {
                continue;
            }
            let (transport, addr, path) = key.clone();
            let (engine, certs) = (Arc::clone(&self.engine), Arc::clone(certs));
            let task = tokio::spawn(async move {
                let path: Arc<str> = Arc::from(path.as_str());
                let result = match transport {
                    Transport::Dot => crate::server::dot(addr, engine, certs).await,
                    Transport::Doh => crate::doh::serve_tcp(addr, engine, certs, path).await,
                    Transport::DohH3 => crate::doh::serve_h3(addr, engine, certs, path).await,
                    Transport::Doq => crate::doq::serve(addr, engine, certs).await,
                };
                if let Err(e) = result {
                    tracing::error!(?transport, %addr, error = %e, "encrypted listener stopped; plain DNS continues");
                }
            });
            running.insert(key, task.abort_handle());
        }
    }
}

// ---------------------------------------------------------------------------------------------- reload

/// `reload` / SIGHUP (B7): re-reads the TOML, validates, recomposes, reloads certificate files.
#[derive(Debug)]
pub struct Reloader {
    path: PathBuf,
    previous: Mutex<Config>,
    certs: Option<Arc<crate::tls::Certs>>,
}

/// Sections recomposed without restart.
const SECTIONS: [&str; 8] = [
    "acl",
    "rrl",
    "recursion",
    "listen",
    "hardening",
    "edns",
    "logging",
    "transfer",
];

impl Reloader {
    #[must_use]
    pub fn new(path: PathBuf, current: Config, certs: Option<Arc<crate::tls::Certs>>) -> Self {
        Self {
            path,
            previous: Mutex::new(current),
            certs,
        }
    }

    /// Applies the TOML on disk; an invalid file changes nothing.
    #[allow(clippy::too_many_lines)] // validate → diff sections → side effects, read top to bottom
    pub fn reload(&self) -> ReloadResponse {
        let failed = |error: String| ReloadResponse {
            ok: false,
            error,
            ..ReloadResponse::default()
        };
        let cfg = match Config::load(&self.path) {
            Ok(cfg) => cfg,
            Err(e) => return failed(format!("{}: {e}", self.path.display())),
        };
        let base = Runtime::from_config(&cfg);
        if let Err(e) = validate(&base) {
            return failed(e);
        }
        if let Some(remote) = REMOTE.load().as_deref() {
            if let Err(e) = validate(&overlay(&base, remote)) {
                return failed(format!("with the Control Plane config: {e}"));
            }
        }
        let Ok(mut previous) = self.previous.lock() else {
            return failed("reload already failed (poisoned state)".into());
        };
        let old = BASE.load();
        let changed =
            |a: &dyn std::fmt::Debug, b: &dyn std::fmt::Debug| format!("{a:?}") != format!("{b:?}");
        let olds: [&dyn std::fmt::Debug; 8] = [
            &old.acl,
            &old.rrl,
            &old.recursion,
            &old.listen,
            &old.hardening,
            &old.edns,
            &old.logging,
            &old.transfer,
        ];
        let news: [&dyn std::fmt::Debug; 8] = [
            &base.acl,
            &base.rrl,
            &base.recursion,
            &base.listen,
            &base.hardening,
            &base.edns,
            &base.logging,
            &base.transfer,
        ];
        let mut applied: Vec<String> = SECTIONS
            .iter()
            .zip(olds.iter().zip(news.iter()))
            .filter(|(_, (a, b))| changed(**a, **b))
            .map(|(name, _)| (*name).to_string())
            .collect();
        let mut restart_required = Vec::new();
        for (key, a, b) in [
            (
                "server.*",
                format!("{:?}", previous.server),
                format!("{:?}", cfg.server),
            ),
            (
                "storage.*",
                format!("{:?}", previous.storage),
                format!("{:?}", cfg.storage),
            ),
            (
                "admin.*",
                format!("{:?}", previous.admin),
                format!("{:?}", cfg.admin),
            ),
            (
                "sync.*",
                format!("{:?}", previous.sync),
                format!("{:?}", cfg.sync),
            ),
            (
                "metrics.*",
                format!("{:?}", previous.metrics),
                format!("{:?}", cfg.metrics),
            ),
            (
                "dnstap.*",
                format!("{:?}", previous.dnstap),
                format!("{:?}", cfg.dnstap),
            ),
            (
                "recursion.cache_entries",
                previous.recursion.cache_entries.to_string(),
                cfg.recursion.cache_entries.to_string(),
            ),
            (
                "recursion.cache_max_mb",
                previous.recursion.cache_max_mb.to_string(),
                cfg.recursion.cache_max_mb.to_string(),
            ),
        ] {
            if a != b {
                restart_required.push(key.to_string());
            }
        }
        if changed(&previous.alerts, &cfg.alerts) {
            applied.push("alerts".into());
        }
        crate::alerts::set_thresholds(&cfg.alerts);
        crate::logs::set_enabled(cfg.telemetry.system_logs);
        if let Some(certs) = &self.certs {
            if let (Some(cert), Some(key)) = (&cfg.tls.cert_file, &cfg.tls.key_file) {
                let loaded = std::fs::read_to_string(cert)
                    .and_then(|c| std::fs::read_to_string(key).map(|k| (c, k)))
                    .map_err(anyhow::Error::from)
                    .and_then(|(c, k)| certs.set_pem(&c, &k));
                match loaded {
                    Ok(()) => applied.push("tls".into()),
                    Err(e) => {
                        tracing::warn!(error = %e, "TLS certificate files not reloaded; keeping the current one");
                    }
                }
            }
        }
        BASE.store(Arc::new(base));
        install();
        *previous = cfg;
        tracing::info!(?applied, ?restart_required, "configuration reloaded");
        ReloadResponse {
            ok: true,
            applied,
            restart_required,
            error: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use magic_dns_proto::v1::{AclSettings, EdnsSettings};

    fn base() -> Runtime {
        let cfg: Config =
            toml::from_str(include_str!("../magic-dnsd.example.toml")).expect("valid example");
        Runtime::from_config(&cfg)
    }

    #[test]
    fn present_sections_replace_the_toml_and_absent_ones_keep_it() {
        let base = base();
        let remote = NodeConfig {
            revision: 7,
            acl: Some(AclSettings {
                allow: vec!["10.0.0.0/8".into()],
                deny: Vec::new(),
            }),
            ..NodeConfig::default()
        };
        let rt = overlay(&base, &remote);
        assert_eq!(rt.config_revision, 7);
        assert_eq!(rt.acl.allow, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(rt.recursion, base.recursion, "absent section = TOML");
        assert!(validate(&base).is_ok(), "the example TOML is valid");
        assert!(validate(&rt).is_ok());
    }

    #[test]
    fn invalid_values_reject_the_whole_revision() {
        let base = base();
        let bad_cidr = NodeConfig {
            revision: 2,
            acl: Some(AclSettings {
                allow: vec!["10.0.0.0/33".into()],
                deny: Vec::new(),
            }),
            ..NodeConfig::default()
        };
        assert!(validate(&overlay(&base, &bad_cidr)).is_err_and(|e| e.starts_with("acl.allow")));
        let bad_payload = NodeConfig {
            revision: 3,
            edns: Some(EdnsSettings {
                udp_payload_size: 100,
                ..EdnsSettings::default()
            }),
            ..NodeConfig::default()
        };
        assert!(validate(&overlay(&base, &bad_payload)).is_err());
        let mut bad_listen = base.clone();
        bad_listen.listen.dot = vec!["not-an-address".into()];
        assert!(validate(&bad_listen).is_err_and(|e| e.starts_with("listen.dot")));
    }
}
