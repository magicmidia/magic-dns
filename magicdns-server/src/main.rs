//! `magic-dnsd`: the `MagicDNS` data plane daemon.
//!
//! Usage: `magic-dnsd [--config <path>] [--register [<token>] [--token-stdin]]`
//! (default config `/etc/magic-dns/magic-dnsd.toml`; `--register` only on the first start, token preferably from
//! stdin or `MAGICDNS_REGISTRATION_TOKEN` so it stays out of `ps`).

mod acl;
mod admin;
mod alerts;
mod config;
mod dnstap;
mod doh;
mod doq;
mod edns;
mod filter;
mod identity;
mod logs;
mod metrics;
mod remote_config;
mod rpz;
mod rrl;
mod runtime;
mod server;
mod stats;
mod sync;
mod telemetry;
mod tls;
#[cfg(test)]
mod transport_tests;
mod tuning;
mod udp;
mod update;
mod views;
mod xfr;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use magic_dns_core::store::Store;

/// Allocations and frees happen on different threads (cache inserts vs. evictions): glibc's per-thread
/// arenas retained ~2.5× the live set in the Onda 11 benchmark; musl's malloc is slow under load.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Grace period on SIGTERM/Ctrl+C before exiting (zero-downtime restarts, docs/15).
const DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Concurrent ALIAS flattening lookups per node (docs/14 §3).
const ALIAS_INFLIGHT: usize = 64;

#[derive(Debug)]
struct Args {
    config: PathBuf,
    register: Option<String>,
}

#[tokio::main]
#[allow(clippy::too_many_lines)] // linear startup sequence; each block is one subsystem
async fn main() -> anyhow::Result<()> {
    {
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        let env =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(env))
            .with(logs::layer())
            .init();
    }
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = parse_args()?;
    let cfg = config::Config::load(&args.config)
        .with_context(|| format!("loading {}", args.config.display()))?;
    runtime::install(runtime::Runtime::from_config(&cfg));
    alerts::set_thresholds(&cfg.alerts);
    tuning::set_node_name(&cfg.sync.node_name);

    // `--register` only enrolls the node and exits (no LMDB, no :53, no admin socket), so it can run
    // as the service user before the service starts. It is also how a lost node re-joins.
    if let Some(token) = args.register {
        let id = identity::register(&cfg.sync, &cfg.storage.path, &token).await?;
        println!("node registered: {} — start the service now", id.node_id);
        return Ok(());
    }

    // Local LMDB first: the node answers from local data even if the Control Plane is down (ADR-002).
    let store = Arc::new(
        Store::open(&cfg.storage.path, cfg.storage.map_size_mb << 20)?.with_journal_limits(
            cfg.transfer.journal_revisions,
            cfg.transfer.journal_max_bytes,
        ),
    );
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        zones = store.zone_serials()?.len(),
        "magic-dnsd starting"
    );
    // TOML overlaid by the last Control Plane node config cached locally (B3).
    remote_config::init(
        runtime::Runtime::from_config(&cfg),
        &store,
        cfg.sync.remote_config,
    )?;

    let started = std::time::Instant::now();
    let filters = filter::Filters::load(&store, &cfg.storage.path);
    let telemetry = cfg
        .telemetry
        .enabled
        .then(|| telemetry::Telemetry::with_answers(cfg.telemetry.buffer, cfg.telemetry.answers));
    let tap = dnstap_target(&cfg.dnstap).map(|target| {
        let identity = cfg
            .dnstap
            .identity
            .clone()
            .unwrap_or_else(|| cfg.sync.node_name.clone());
        (dnstap::Tap::new(&identity), target)
    });
    let transfers = xfr::Transfers::load(Arc::clone(&store));
    let views = views::Views::load(Arc::clone(&store));
    let mut engine = engine(
        &cfg.recursion,
        Arc::clone(&store),
        Arc::clone(&filters),
        Arc::clone(&transfers),
        Arc::clone(&views),
    )?;
    let cidrs = |list: &[String], what: &str| -> anyhow::Result<acl::CidrSet> {
        acl::CidrSet::parse_all(list).with_context(|| what.to_string())
    };
    // Validated at start; applied from the runtime (`tuning`), like `[recursion] allow`.
    cidrs(&cfg.acl.allow, "[acl] allow")?;
    cidrs(&cfg.acl.deny, "[acl] deny")?;
    cidrs(&cfg.rrl.exempt, "[rrl] exempt")?; // validated at start; applied from the runtime
    // Always present: `[rrl]` is switched on and off by the runtime (docs/16 A13).
    engine.rrl = Some(Arc::new(rrl::Rrl::new()));
    engine.telemetry = telemetry.clone();
    engine.dnstap = tap.as_ref().map(|(t, _)| Arc::clone(t));
    let engine = Arc::new(engine);
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(resolver) = &engine.resolver {
        tuning::attach_resolver(resolver);
        tasks.spawn(forever(Arc::clone(resolver).address_family_loop()));
        tasks.spawn(forever(trust_anchor_loop(
            Arc::clone(resolver),
            Arc::clone(&store),
        )));
    }
    tasks.spawn(forever(Arc::clone(&transfers).run()));
    if let Some((tap, target)) = tap {
        tasks.spawn(forever(tap.run(target)));
    }
    if let Some(addr) = cfg.metrics.listen {
        let sources = metrics::Sources {
            store: Arc::clone(&store),
            resolver: engine.resolver.clone(),
            filters: Arc::clone(&filters),
            telemetry: telemetry.clone(),
            rrl: engine.rrl.clone(),
            started,
        };
        // Like the admin API: a metrics bind failure must not stop DNS.
        tokio::spawn(async move {
            if let Err(e) = metrics::serve(addr, sources).await {
                tracing::error!(error = %e, "metrics endpoint unavailable; DNS service continues");
            }
        });
    }
    tasks.spawn(forever(Arc::clone(&filters).arp_loop()));
    let udp_options = udp::Options {
        workers: cfg.server.workers,
        cpu_pinning: cfg.server.cpu_pinning,
        io_uring: cfg.server.io_uring,
        batch: cfg.server.udp_batch,
    };
    for addr in &cfg.server.listen {
        udp::start(*addr, &engine, udp_options)?;
        tasks.spawn(server::tcp(*addr, Arc::clone(&engine)));
    }
    // Encrypted transports (docs/12 §5) share one hot-swappable certificate. Their listeners follow the
    // runtime `listen` section (TOML or Control Plane, B3). A bad certificate or a bind failure disables
    // DoT/DoH/DoQ only: plain DNS (Do53) must never go down with it.
    let wants_tls = {
        let rt = runtime::current();
        let l = &rt.listen;
        cfg.tls.cert_file.is_some()
            || cfg.tls.uses_control_plane()
            || !(l.dot.is_empty() && l.doh.is_empty() && l.doq.is_empty())
    };
    let certs = wants_tls.then(|| match tls::load(&cfg.tls, &cfg.storage.path) {
        Ok(certs) => certs,
        Err(e) => {
            tracing::error!(error = %e, "TLS certificate unusable; DoT/DoH/DoQ disabled, plain DNS keeps running");
            Arc::new(tls::Certs::default())
        }
    });
    remote_config::start_listeners(Arc::clone(&engine), certs.clone());
    // XoT masters (RFC 9103): verified with the internal CA, shown the node certificate under mTLS.
    transfers.set_tls(
        certs
            .clone()
            .unwrap_or_else(|| tls::with_ca(&cfg.storage.path)),
    );
    let reloader = Arc::new(remote_config::Reloader::new(
        args.config.clone(),
        config::Config::load(&args.config)?,
        certs.clone(),
    ));
    #[cfg(unix)]
    {
        let reloader = Arc::clone(&reloader);
        tokio::spawn(async move {
            let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while hup.recv().await.is_some() {
                let r = reloader.reload();
                if !r.ok {
                    tracing::error!(error = %r.error, "reload (SIGHUP) rejected; configuration unchanged");
                }
            }
        });
    }

    let identity = identity::Identity::load(&cfg.storage.path)?;
    if identity.is_none() {
        // Still serve local data; sync starts after `magic-dnsd --register <token>`.
        tracing::warn!(
            "node not registered: run `magic-dnsd --register --token-stdin` (or MAGICDNS_REGISTRATION_TOKEN) to sync with the Control Plane"
        );
    }
    let node = identity.map(|identity| {
        tracing::info!(node_id = %identity.node_id, "sync enabled");
        let node = sync::Node::new(
            Arc::clone(&store),
            cfg.sync,
            cfg.storage.path.clone(),
            identity,
            engine.resolver.clone(),
            Arc::clone(&transfers),
            Arc::clone(&filters),
            Arc::clone(&views),
        );
        tasks.spawn(forever(sync::reconcile_loop(Arc::clone(&node))));
        tasks.spawn(forever(sync::heartbeat_loop(Arc::clone(&node))));
        tasks.spawn(forever(sync::nats_loop(Arc::clone(&node))));
        if let Some(certs) = certs.as_ref().filter(|_| cfg.tls.uses_control_plane()) {
            tasks.spawn(forever(tls::control_plane_loop(
                Arc::clone(certs),
                Arc::clone(&node),
            )));
        }
        node
    });
    if let Some(telemetry) = &telemetry {
        tasks.spawn(forever(Arc::clone(telemetry).run(node.clone())));
    }
    // Daemon logs go to the Control Plane only once the node is registered (B12).
    logs::set_enabled(cfg.telemetry.system_logs && node.is_some());
    if let Some(node) = &node {
        tasks.spawn(forever(logs::run(Arc::clone(node))));
    }
    tasks.spawn(forever(alerts::run(alerts::Sources {
        store: Arc::clone(&store),
        resolver: engine.resolver.clone(),
        filters: Arc::clone(&filters),
        certs: certs.clone(),
        node: node.clone(),
        cache_capacity: if cfg.recursion.enabled {
            runtime::current().recursion.cache_entries
        } else {
            0
        },
        // shortcut: the configured backend; a refused io_uring falls back to epoll inside udp.rs unseen here.
        io_backend: if cfg.server.io_uring && cfg!(all(target_os = "linux", feature = "io-uring")) {
            "io_uring"
        } else {
            "epoll"
        },
    })));

    let admin = admin::Admin {
        store: Arc::clone(&store),
        resolver: engine.resolver.clone(),
        filters: Arc::clone(&filters),
        telemetry,
        node,
        listen: cfg.server.listen.clone(),
        started,
        views: Arc::clone(&engine.views),
        reloader,
    };
    // The admin API is a convenience: failing to bind it (e.g. no /run/magic-dns outside systemd)
    // must not stop DNS service.
    tokio::spawn(async move {
        if let Err(e) = admin::serve(&cfg.admin, admin).await {
            tracing::error!(error = %e, "admin api unavailable; DNS service continues");
        }
    });

    tokio::select! {
        () = shutdown_signal() => {
            // Short drain: in-flight slow-path answers go out; a replacement started with the same
            // config (SO_REUSEPORT) already receives the new queries.
            tracing::info!("shutting down (draining {} s)", DRAIN.as_secs());
            tokio::time::sleep(DRAIN).await;
        }
        Some(result) = tasks.join_next() => {
            // A DNS listener failing to bind is fatal; report it instead of running half-deaf.
            result??;
        }
    }
    // LMDB commits are atomic: dropping the store here is a clean shutdown.
    Ok(())
}

/// `DNSTap` collector from the config (Unix socket wins over TCP).
fn dnstap_target(cfg: &config::DnstapConfig) -> Option<dnstap::Target> {
    #[cfg(unix)]
    if let Some(path) = &cfg.socket {
        return Some(dnstap::Target::Unix(path.clone()));
    }
    cfg.tcp.clone().map(dnstap::Target::Tcp)
}

/// LMDB `meta` key of the RFC 5011 root anchor state (docs/16 A14).
const TRUST_ANCHORS_KEY: &str = "trust_anchors_5011";

/// Restores the RFC 5011 anchor state, then refreshes `DNSKEY .` hourly and saves every change.
/// shortcut: fixed 1 h query interval (RFC 5011 §2.3 derives it from the DNSKEY TTL and RRSIG
/// expiry); derive it if root keys ever change faster.
async fn trust_anchor_loop(
    resolver: Arc<magic_dns_resolver::Resolver>,
    store: Arc<magic_dns_core::store::Store>,
) {
    if let Ok(Some(saved)) = store.local_blob(TRUST_ANCHORS_KEY) {
        if !resolver.restore_trust_anchors(&String::from_utf8_lossy(&saved)) {
            tracing::warn!("saved RFC 5011 anchor state unusable; configured anchors kept");
        }
    }
    let mut saved = resolver.trust_anchor_state();
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        ticker.tick().await;
        if !resolver.policy().dnssec_validation {
            continue;
        }
        resolver.refresh_trust_anchors().await;
        let state = resolver.trust_anchor_state();
        if state != saved {
            let s = Arc::clone(&store);
            let text = state.clone();
            let written = tokio::task::spawn_blocking(move || {
                s.set_local_blob(TRUST_ANCHORS_KEY, Some(text.as_bytes()))
            })
            .await;
            match written {
                Ok(Ok(())) => saved = state,
                Ok(Err(e)) => tracing::warn!(error = %e, "saving RFC 5011 anchor state"),
                Err(e) => tracing::warn!(error = %e, "saving RFC 5011 anchor state"),
            }
        }
    }
}

fn engine(
    cfg: &config::RecursionConfig,
    store: Arc<Store>,
    filters: Arc<filter::Filters>,
    transfers: Arc<xfr::Transfers>,
    views: Arc<views::Views>,
) -> anyhow::Result<server::Engine> {
    // Validated here; applied from the runtime (`tuning`).
    for c in &cfg.allow {
        acl::Cidr::parse(c).context("[recursion] allow")?;
    }
    for spec in &cfg.forwarders {
        magic_dns_resolver::upstream::Target::parse(spec).context("[recursion] forwarders")?;
    }
    let resolver = cfg.enabled.then(|| {
        let defaults = magic_dns_resolver::Config::default();
        magic_dns_resolver::Resolver::new(magic_dns_resolver::Config {
            forwarders: cfg.forwarders.clone(),
            root_hints: if cfg.root_hints.is_empty() {
                defaults.root_hints
            } else {
                cfg.root_hints.clone()
            },
            // Sizes from the runtime: the TOML overlaid by the cached Control Plane config (start-only).
            cache_entries: runtime::current().recursion.cache_entries,
            cache_max_bytes: u64::from(runtime::current().recursion.cache_max_mb) << 20,
            serve_stale: std::time::Duration::from_secs(cfg.serve_stale_secs),
            dns64_prefix: cfg.dns64_prefix,
            query_timeout: std::time::Duration::from_millis(cfg.query_timeout_ms),
            dnssec_validation: cfg.dnssec_validation,
            on_bogus: Some(|| stats::STATS.dnssec_bogus_answer()),
            ..defaults
        })
    });
    tracing::info!(
        enabled = cfg.enabled,
        forwarders = cfg.forwarders.len(),
        "recursion"
    );
    Ok(server::Engine {
        store,
        resolver,
        inflight: Arc::new(tokio::sync::Semaphore::new(cfg.max_inflight)),
        filters,
        telemetry: None,
        dnstap: None,
        transfers,
        rrl: None,
        views,
        alias_inflight: Arc::new(tokio::sync::Semaphore::new(ALIAS_INFLIGHT)),
    })
}

/// SIGINT/Ctrl+C everywhere, plus SIGTERM (systemd stop) on Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn forever(task: impl Future<Output = ()>) -> anyhow::Result<()> {
    task.await;
    Ok(())
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = Args {
        config: PathBuf::from("/etc/magic-dns/magic-dnsd.toml"),
        register: None,
    };
    let (mut register, mut token_arg, mut token_stdin) = (false, None, false);
    let mut it = std::env::args().skip(1).peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" | "-c" => args.config = it.next().context("--config needs a path")?.into(),
            "--register" => {
                register = true;
                token_arg = it.next_if(|next| !next.starts_with('-'));
            }
            "--token-stdin" => token_stdin = true,
            "--version" | "-V" => {
                println!("magic-dnsd {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => anyhow::bail!(
                "usage: magic-dnsd [--config <path>] [--register [<token>] [--token-stdin]]"
            ),
        }
    }
    if register {
        let stdin_line = || {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).map(|_| line)
        };
        args.register = Some(registration_token(
            token_arg,
            token_stdin,
            std::env::var(REGISTRATION_TOKEN_ENV).ok(),
            stdin_line,
        )?);
    } else if token_stdin {
        anyhow::bail!("--token-stdin only makes sense with --register");
    }
    Ok(args)
}

/// Env var holding the registration token, so it never shows up in `ps` / `/proc/<pid>/cmdline`.
const REGISTRATION_TOKEN_ENV: &str = "MAGICDNS_REGISTRATION_TOKEN";

/// `--token-stdin` (first line) wins, then `--register <token>` (kept for compatibility; visible in
/// `ps`), then `MAGICDNS_REGISTRATION_TOKEN`.
fn registration_token(
    arg: Option<String>,
    from_stdin: bool,
    env: Option<String>,
    read_stdin: impl FnOnce() -> std::io::Result<String>,
) -> anyhow::Result<String> {
    let token = if from_stdin {
        read_stdin().context("reading the registration token from stdin")?
    } else {
        arg.or(env).unwrap_or_default()
    };
    let token = token.trim();
    anyhow::ensure!(
        !token.is_empty(),
        "--register needs a token: --token-stdin, {REGISTRATION_TOKEN_ENV} or --register <token>"
    );
    Ok(token.to_owned())
}

#[cfg(test)]
mod registration_tests {
    use super::registration_token;

    #[test]
    fn registration_token_sources() {
        let never = || -> std::io::Result<String> { panic!("stdin not requested") };
        let env = || Some("from-env".to_owned());
        assert_eq!(
            registration_token(None, false, env(), never).unwrap(),
            "from-env"
        );
        assert_eq!(
            registration_token(Some("arg".into()), false, env(), never).unwrap(),
            "arg"
        );
        let stdin = || Ok("from-stdin\n".to_owned());
        assert_eq!(
            registration_token(Some("arg".into()), true, env(), stdin).unwrap(),
            "from-stdin"
        );
        assert!(registration_token(None, false, None, never).is_err());
        assert!(registration_token(None, true, None, || Ok("\n".to_owned())).is_err());
    }
}
