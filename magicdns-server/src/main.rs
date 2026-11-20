//! `magic-dnsd`: the `MagicDNS` data plane daemon.
//!
//! Usage: `magic-dnsd [--config <path>]` (default `/etc/magic-dns/magic-dnsd.toml`).

mod config;
mod server;
mod sync;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use magic_dns_core::store::Store;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config_path = parse_args()?;
    let cfg = config::Config::load(&config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;

    // Local LMDB first: the node answers from local data even if the Control Plane is down (ADR-002).
    let store = Arc::new(Store::open(
        &cfg.storage.path,
        cfg.storage.map_size_mb << 20,
    )?);
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        zones = store.zone_serials()?.len(),
        "magic-dnsd starting"
    );

    let mut tasks = tokio::task::JoinSet::new();
    for addr in cfg.server.listen {
        tasks.spawn(server::udp(addr, Arc::clone(&store)));
        tasks.spawn(server::tcp(addr, Arc::clone(&store)));
    }
    let interval = Duration::from_secs(cfg.sync.interval_secs.max(1));
    tasks.spawn({
        let store = Arc::clone(&store);
        async move {
            sync::run(store, cfg.sync.gateway, cfg.sync.node_id, interval).await;
            Ok(())
        }
    });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
        Some(result) = tasks.join_next() => {
            // A listener failing to bind is fatal; report it instead of running half-deaf.
            result??;
        }
    }
    Ok(())
}

fn parse_args() -> anyhow::Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (None, _) => Ok(PathBuf::from("/etc/magic-dns/magic-dnsd.toml")),
        (Some("--config" | "-c"), Some(path)) => Ok(PathBuf::from(path)),
        (Some("--version" | "-V"), _) => {
            println!("magic-dnsd {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        _ => anyhow::bail!("usage: magic-dnsd [--config <path>]"),
    }
}
