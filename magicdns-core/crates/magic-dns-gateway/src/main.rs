//! magic-dns-gateway: serves `SyncService` to magic-dnsd agents, reading the `PostgreSQL` contract
//! views (ADR-008). Configuration via environment:
//! - `MAGICDNS_GATEWAY_DATABASE_URL` (required), e.g. `postgres://user:pass@127.0.0.1:5433/magicdns`
//! - `MAGICDNS_GATEWAY_LISTEN` (default `127.0.0.1:50051`; no TLS until Onda 3, so keep it local)

mod snapshot;

use std::collections::HashMap;
use std::pin::Pin;

use anyhow::Context;
use deadpool_postgres::{Manager, Pool};
use magic_dns_proto::v1::sync_service_server::{SyncService, SyncServiceServer};
use magic_dns_proto::v1::{
    CheckStateRequest, CheckStateResponse, StreamZoneSnapshotRequest, SyncAction, ZoneSnapshot,
    ZoneState,
};
use tokio_stream::Stream;
use tonic::codec::CompressionEncoding;
use tonic::{Request, Response, Status};

#[derive(Debug)]
struct Gateway {
    pool: Pool,
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "database error");
    Status::internal("database unavailable")
}

#[tonic::async_trait]
impl SyncService for Gateway {
    async fn check_state(
        &self,
        request: Request<CheckStateRequest>,
    ) -> Result<Response<CheckStateResponse>, Status> {
        let req = request.into_inner();
        let client = self.pool.get().await.map_err(internal)?;
        let rows = client
            .query("SELECT zone_id::text, serial FROM gw_v1_zone_snapshot", &[])
            .await
            .map_err(internal)?;
        let current: HashMap<String, u64> = rows
            .iter()
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    u64::try_from(r.get::<_, i64>(1)).unwrap_or_default(),
                )
            })
            .collect();
        let local: HashMap<&str, u64> = req
            .zones
            .iter()
            .map(|z| (z.zone_id.as_str(), z.serial))
            .collect();

        // shortcut: always full snapshots; StreamZoneDeltas (≤ 50 revisions) arrives in Onda 3.
        let mut zones: Vec<ZoneState> = current
            .iter()
            .map(|(id, &serial)| {
                let action = match local.get(id.as_str()) {
                    Some(&s) if s == serial => SyncAction::UpToDate,
                    _ => SyncAction::Snapshot,
                };
                ZoneState {
                    zone_id: id.clone(),
                    current_serial: serial,
                    action: action.into(),
                }
            })
            .collect();
        zones.extend(
            local
                .keys()
                .filter(|id| !current.contains_key(**id))
                .map(|id| ZoneState {
                    zone_id: (*id).to_owned(),
                    current_serial: 0,
                    action: SyncAction::Delete.into(),
                }),
        );
        tracing::debug!(node = %req.node_id, zones = zones.len(), "check_state");
        Ok(Response::new(CheckStateResponse { zones }))
    }

    type StreamZoneSnapshotStream =
        Pin<Box<dyn Stream<Item = Result<ZoneSnapshot, Status>> + Send>>;

    async fn stream_zone_snapshot(
        &self,
        request: Request<StreamZoneSnapshotRequest>,
    ) -> Result<Response<Self::StreamZoneSnapshotStream>, Status> {
        let req = request.into_inner();
        let client = self.pool.get().await.map_err(internal)?;
        let ids: Option<Vec<String>> = (!req.zone_ids.is_empty()).then_some(req.zone_ids);
        let rows = client
            .query(
                "SELECT zone_id::text, view_id::text, zone_name, serial, snapshot FROM gw_v1_zone_snapshot \
                 WHERE $1::text[] IS NULL OR zone_id::text = ANY($1)",
                &[&ids],
            )
            .await
            .map_err(internal)?;
        tracing::info!(node = %req.node_id, zones = rows.len(), "stream_zone_snapshot");

        // shortcut: rows are materialized before streaming; switch to a portal/cursor past ~10k zones.
        // A row that breaks the contract is logged and skipped: other zones still sync.
        let items: Vec<Result<ZoneSnapshot, Status>> = rows
            .into_iter()
            .filter_map(|r| {
                let zone_id: String = r.get(0);
                snapshot::to_proto(zone_id.clone(), r.get(1), r.get(2), r.get(3), r.get(4))
                    .inspect_err(
                        |e| tracing::error!(%zone_id, error = %e, "snapshot contract mismatch"),
                    )
                    .ok()
                    .map(Ok)
            })
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let url = std::env::var("MAGICDNS_GATEWAY_DATABASE_URL")
        .context("MAGICDNS_GATEWAY_DATABASE_URL is required")?;
    let listen =
        std::env::var("MAGICDNS_GATEWAY_LISTEN").unwrap_or_else(|_| "127.0.0.1:50051".into());

    let pg = url
        .parse::<tokio_postgres::Config>()
        .context("invalid MAGICDNS_GATEWAY_DATABASE_URL")?;
    let manager = Manager::new(pg, tokio_postgres::NoTls);
    let pool = Pool::builder(manager).max_size(8).build()?;

    let addr = listen.parse().context("invalid MAGICDNS_GATEWAY_LISTEN")?;
    tracing::info!(%addr, version = env!("CARGO_PKG_VERSION"), "magic-dns-gateway listening");
    tonic::transport::Server::builder()
        .add_service(
            SyncServiceServer::new(Gateway { pool })
                .send_compressed(CompressionEncoding::Zstd)
                .accept_compressed(CompressionEncoding::Zstd)
                .max_encoding_message_size(256 << 20),
        )
        .serve_with_shutdown(addr, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
