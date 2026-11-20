//! `magic-dnsd`: the `MagicDNS` data plane daemon.
//!
//! Usage: `magic-dnsd [--config <path>] [--register <token>]`
//! (default config `/etc/magic-dns/magic-dnsd.toml`; `--register` only on the first start).

mod admin;
mod config;
mod identity;
mod server;
mod stats;
mod sync;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use magic_dns_core::store::Store;

#[derive(Debug)]
struct Args {
    config: PathBuf,
    register: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args = parse_args()?;
    let cfg = config::Config::load(&args.config)
        .with_context(|| format!("loading {}", args.config.display()))?;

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
    for addr in &cfg.server.listen {
        tasks.spawn(server::udp(*addr, Arc::clone(&store)));
        tasks.spawn(server::tcp(*addr, Arc::clone(&store)));
    }

    // --register always wins: it is also how a node with a lost/expired identity re-joins.
    let identity = match (identity::Identity::load(&cfg.storage.path)?, args.register) {
        (_, Some(token)) => {
            let id = identity::register(&cfg.sync, &cfg.storage.path, &token).await?;
            tracing::info!(node_id = %id.node_id, "node registered");
            Some(id)
        }
        (Some(id), None) => Some(id),
        (None, None) => {
            // Still serve local data; sync starts after `--register`.
            tracing::warn!(
                "node not registered: start once with --register <token> to sync with the Control Plane"
            );
            None
        }
    };
    let node = identity.map(|identity| {
        tracing::info!(node_id = %identity.node_id, "sync enabled");
        let node = sync::Node::new(
            Arc::clone(&store),
            cfg.sync,
            cfg.storage.path.clone(),
            identity,
        );
        tasks.spawn(forever(sync::reconcile_loop(Arc::clone(&node))));
        tasks.spawn(forever(sync::heartbeat_loop(Arc::clone(&node))));
        tasks.spawn(forever(sync::nats_loop(Arc::clone(&node))));
        node
    });

    let admin = admin::Admin {
        store: Arc::clone(&store),
        node,
        listen: cfg.server.listen.clone(),
        started: std::time::Instant::now(),
    };
    tasks.spawn(async move { admin::serve(&cfg.admin, admin).await });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
        Some(result) = tasks.join_next() => {
            // A listener failing to bind is fatal; report it instead of running half-deaf.
            result??;
        }
    }
    Ok(())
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
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" | "-c" => args.config = it.next().context("--config needs a path")?.into(),
            "--register" => args.register = Some(it.next().context("--register needs a token")?),
            "--version" | "-V" => {
                println!("magic-dnsd {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => anyhow::bail!("usage: magic-dnsd [--config <path>] [--register <token>]"),
        }
    }
    Ok(args)
}
