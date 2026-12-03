//! `magic-dns-gateway`: serves `SyncService`/`NodeService` to magic-dnsd agents over TLS (mTLS for
//! everything but registration), reads the Control Plane contract views and publishes deltas to NATS
//! (ADR-008, docs/07).
//!
//! Environment:
//! - `MAGICDNS_GATEWAY_DATABASE_URL` (required): `postgres://`, `mysql://` or `sqlite:` (decisão 8-7b)
//! - `MAGICDNS_GATEWAY_CONTROL_PLANE_URL` (required, e.g. `http://127.0.0.1:8000`)
//! - `MAGICDNS_GATEWAY_INTERNAL_SECRET` (required, same as Laravel's `MAGICDNS_INTERNAL_SECRET`)
//! - `MAGICDNS_GATEWAY_LISTEN` (default `127.0.0.1:50051`)
//! - `MAGICDNS_GATEWAY_HOSTNAMES` (comma separated SANs for the gateway certificate)
//! - `MAGICDNS_GATEWAY_TLS_DIR` (default `./data/magic-dns-gateway/tls`)
//! - `MAGICDNS_GATEWAY_NATS_URL` (default `tls://127.0.0.1:4222`), `MAGICDNS_GATEWAY_NATS_USER`/`_PASSWORD`
//! - `MAGICDNS_GATEWAY_SECRETS_KEY` (optional, same as Laravel's `MAGICDNS_SECRETS_KEY`): needed to sign
//!   DNSSEC zones and to hand out TSIG keys and TLS certificates (docs/12 §1)
//! - `MAGICDNS_GATEWAY_QUERY_LOG_SINK` (`postgres` default, or `timescale`) and
//!   `MAGICDNS_GATEWAY_TIMESCALE_URL` (docs/11 §9)
//! - `MAGICDNS_GATEWAY_PKCS11_MODULE`/`_TOKEN`/`_PIN` (optional): DNSSEC keys in an HSM
//! - `MAGICDNS_GATEWAY_NATS_ISSUER_SEED` (optional, `SA…`): answers the NATS auth callout for nodes;
//!   `MAGICDNS_GATEWAY_NATS_ACCOUNT` (default `MAGICDNS`); `MAGICDNS_GATEWAY_NATS_SYS_USER`/`_PASSWORD`
//!   (optional system-account user that closes connections of isolated nodes)
//!
//! Subcommands: `magic-dns-gateway issue-cert <common-name> <out-dir> [hostnames...]` writes a CA-signed
//! certificate (e.g. for the NATS server) plus `ca.pem`; `magic-dns-gateway nats-issuer` prints a new
//! callout issuer key pair.

mod control_plane;
mod db;
mod dnssec;
mod logs;
mod nats_auth;
mod node_config;
mod pkcs11;
mod publisher;
mod secrets;
mod security;
mod services;
mod snapshot;
mod telemetry;
mod tls;

use std::path::PathBuf;

use anyhow::Context;
use magic_dns_proto::v1::node_service_server::NodeServiceServer;
use magic_dns_proto::v1::sync_service_server::SyncServiceServer;
use tonic::codec::CompressionEncoding;

use crate::control_plane::ControlPlane;
use crate::services::Gateway;

const MAX_MESSAGE: usize = 256 << 20;

fn env(name: &str) -> anyhow::Result<String> {
    std::env::var(name).with_context(|| format!("{name} is required"))
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

#[tokio::main]
#[allow(clippy::too_many_lines)] // linear startup sequence
async fn main() -> anyhow::Result<()> {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    if std::env::args().nth(1).as_deref() == Some("nats-issuer") {
        let (seed, public) = nats_auth::Issuer::generate()?;
        println!(
            "MAGICDNS_GATEWAY_NATS_ISSUER_SEED={seed}
issuer (nats.conf auth_callout): {public}"
        );
        return Ok(());
    }
    // The gateway's own logs also go to `system_logs` (B12).
    let (gateway_logs, log_rx) = logs::GatewayLogs::new();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .with(gateway_logs)
        .init();
    // One crypto provider for tonic, reqwest and async-nats (ring: no C toolchain needed).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cp = ControlPlane::new(
        &env("MAGICDNS_GATEWAY_CONTROL_PLANE_URL")?,
        env("MAGICDNS_GATEWAY_INTERNAL_SECRET")?,
    )?;
    let hostnames: Vec<String> = env_or("MAGICDNS_GATEWAY_HOSTNAMES", "localhost")
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .collect();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("issue-cert") {
        let (Some(cn), Some(out)) = (args.get(1), args.get(2)) else {
            anyhow::bail!(
                "usage: magic-dns-gateway issue-cert <common-name> <out-dir> [hostnames...]"
            );
        };
        let sans: Vec<String> = if args.len() > 3 {
            args[3..].to_vec()
        } else {
            vec![cn.clone()]
        };
        tls::issue(&cp, cn, &sans)
            .await?
            .write(&PathBuf::from(out))?;
        println!("certificate for {cn} written to {out}");
        return Ok(());
    }

    let db = db::Db::connect(&env("MAGICDNS_GATEWAY_DATABASE_URL")?, 8)
        .context("invalid MAGICDNS_GATEWAY_DATABASE_URL")?;
    tokio::spawn(logs::run(db.clone(), log_rx));
    let sink = telemetry::sink(
        &db,
        &env_or("MAGICDNS_GATEWAY_QUERY_LOG_SINK", "postgres"),
        std::env::var("MAGICDNS_GATEWAY_TIMESCALE_URL")
            .ok()
            .as_deref(),
    )?;
    let hsm = pkcs11::Hsm::from_env()?.map(std::sync::Arc::new);

    // Fresh identity at each start: short-lived certificates, nothing to rotate on disk.
    let identity = tls::issue(&cp, "magic-dns-gateway", &hostnames)
        .await
        .context("gateway certificate")?;
    let tls_dir = std::env::var("MAGICDNS_GATEWAY_TLS_DIR")
        .map_or_else(|_| tls::default_dir(), PathBuf::from);
    identity.write(&tls_dir)?;

    let nats_url = env_or("MAGICDNS_GATEWAY_NATS_URL", "tls://127.0.0.1:4222");
    let connect = |user: String, password: String| {
        async_nats::ConnectOptions::with_user_and_password(user, password)
            .require_tls(true)
            .add_root_certificates(tls_dir.join("ca.pem"))
            .add_client_certificate(tls_dir.join("cert.pem"), tls_dir.join("key.pem"))
            .retry_on_initial_connect()
            .connect(nats_url.clone())
    };
    let nats = connect(
        env_or("MAGICDNS_GATEWAY_NATS_USER", "gateway"),
        env("MAGICDNS_GATEWAY_NATS_PASSWORD")?,
    )
    .await
    .context("nats connect")?;
    let kek = if let Ok(v) = std::env::var("MAGICDNS_GATEWAY_SECRETS_KEY") {
        Some(std::sync::Arc::new(
            secrets::Kek::from_base64(&v).context("MAGICDNS_GATEWAY_SECRETS_KEY")?,
        ))
    } else {
        tracing::warn!(
            "MAGICDNS_GATEWAY_SECRETS_KEY not set: DNSSEC zones, TSIG and TLS certificates are unavailable"
        );
        None
    };
    if let Ok(seed) = std::env::var("MAGICDNS_GATEWAY_NATS_ISSUER_SEED") {
        let callout = nats_auth::Callout {
            db: db.clone(),
            issuer: std::sync::Arc::new(
                nats_auth::Issuer::from_seed(&seed).context("MAGICDNS_GATEWAY_NATS_ISSUER_SEED")?,
            ),
            account: env_or("MAGICDNS_GATEWAY_NATS_ACCOUNT", "MAGICDNS"),
            connections: std::sync::Arc::default(),
        };
        if let (Ok(user), Ok(password)) = (
            std::env::var("MAGICDNS_GATEWAY_NATS_SYS_USER"),
            std::env::var("MAGICDNS_GATEWAY_NATS_SYS_PASSWORD"),
        ) {
            let sys = connect(user, password)
                .await
                .context("nats system connect")?;
            tokio::spawn(callout.clone().watch(sys));
        } else {
            tracing::warn!(
                "MAGICDNS_GATEWAY_NATS_SYS_USER not set: isolated nodes keep NATS until their JWT expires"
            );
        }
        tokio::spawn(callout.serve(nats.clone()));
    }
    tokio::spawn(publisher::run(publisher::Publisher {
        db: db.clone(),
        nats,
        kek: kek.clone(),
    }));

    let gateway = Gateway {
        sink,
        db,
        cp,
        nodes: std::sync::Arc::default(),
        signed: std::sync::Arc::default(),
        kek,
        hsm,
    };
    let addr = env_or("MAGICDNS_GATEWAY_LISTEN", "127.0.0.1:50051")
        .parse()
        .context("invalid MAGICDNS_GATEWAY_LISTEN")?;
    tracing::info!(%addr, version = env!("CARGO_PKG_VERSION"), "magic-dns-gateway listening (TLS)");
    tonic::transport::Server::builder()
        .tls_config(identity.server_tls())?
        .add_service(
            SyncServiceServer::new(gateway.clone())
                .send_compressed(CompressionEncoding::Zstd)
                .accept_compressed(CompressionEncoding::Zstd)
                .max_encoding_message_size(MAX_MESSAGE),
        )
        .add_service(
            magic_dns_proto::v1::telemetry_service_server::TelemetryServiceServer::new(
                gateway.clone(),
            )
            .accept_compressed(CompressionEncoding::Zstd)
            .send_compressed(CompressionEncoding::Zstd)
            .max_decoding_message_size(MAX_MESSAGE),
        )
        .add_service(NodeServiceServer::new(gateway))
        .serve_with_shutdown(addr, shutdown_signal())
        .await?;
    Ok(())
}

/// Ctrl+C everywhere, plus SIGTERM (systemd/Kubernetes stop) on Unix.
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
