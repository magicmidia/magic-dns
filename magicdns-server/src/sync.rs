//! Pull-based convergence with the Control Plane (docs/03 §4.1 item 2): `CheckState`, then a
//! `StreamZoneSnapshot` for the zones that changed. NATS push arrives in Onda 3.

use std::sync::Arc;
use std::time::Duration;

use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData};
use magic_dns_proto::v1::sync_service_client::SyncServiceClient;
use magic_dns_proto::v1::{
    CheckStateRequest, StreamZoneSnapshotRequest, SyncAction, ZoneSerial, ZoneSnapshot,
};
use tonic::codec::CompressionEncoding;
use tonic::transport::Channel;

pub async fn run(store: Arc<Store>, gateway: String, node_id: String, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    let mut client: Option<SyncServiceClient<Channel>> = None;
    loop {
        ticker.tick().await;
        if client.is_none() {
            match SyncServiceClient::connect(gateway.clone()).await {
                Ok(c) => {
                    client = Some(
                        c.accept_compressed(CompressionEncoding::Zstd)
                            .send_compressed(CompressionEncoding::Zstd),
                    );
                }
                Err(e) => {
                    tracing::warn!(%gateway, error = %e, "gateway unreachable; serving local data");
                    continue;
                }
            }
        }
        if let Some(c) = client.as_mut() {
            if let Err(e) = converge(c, &store, &node_id).await {
                tracing::warn!(error = %e, "sync failed; will retry");
                client = None;
            }
        }
    }
}

async fn converge(
    client: &mut SyncServiceClient<Channel>,
    store: &Arc<Store>,
    node_id: &str,
) -> anyhow::Result<()> {
    let local = blocking(store, Store::zone_serials).await??;
    let zones = local
        .into_iter()
        .map(|(zone_id, serial)| ZoneSerial {
            zone_id,
            serial: u64::from(serial),
        })
        .collect();
    let state = client
        .check_state(CheckStateRequest {
            node_id: node_id.into(),
            zones,
        })
        .await?
        .into_inner();

    let mut to_fetch = Vec::new();
    for zone in state.zones {
        match SyncAction::try_from(zone.action).unwrap_or(SyncAction::Unspecified) {
            SyncAction::Snapshot | SyncAction::Deltas => to_fetch.push(zone.zone_id),
            SyncAction::Delete => {
                let id = zone.zone_id.clone();
                blocking(store, move |s| s.delete_zone(&id)).await??;
                tracing::info!(zone_id = %zone.zone_id, "zone removed");
            }
            SyncAction::UpToDate | SyncAction::Unspecified => {}
        }
    }
    if to_fetch.is_empty() {
        return Ok(());
    }

    let mut stream = client
        .stream_zone_snapshot(StreamZoneSnapshotRequest {
            node_id: node_id.into(),
            zone_ids: to_fetch,
        })
        .await?
        .into_inner();
    while let Some(snapshot) = stream.message().await? {
        let (name, serial) = (snapshot.name.clone(), snapshot.serial);
        if let Some(zone) = to_zone_data(snapshot) {
            blocking(store, move |s| s.replace_zone(&zone)).await??;
            tracing::info!(zone = %name, serial, "zone synced");
        } else {
            tracing::error!(zone = %name, serial, "invalid snapshot skipped");
        }
    }
    Ok(())
}

/// LMDB writes are blocking: keep them off the async workers.
async fn blocking<T: Send + 'static>(
    store: &Arc<Store>,
    f: impl FnOnce(&Store) -> T + Send + 'static,
) -> anyhow::Result<T> {
    let store = Arc::clone(store);
    Ok(tokio::task::spawn_blocking(move || f(&store)).await?)
}

fn to_zone_data(s: ZoneSnapshot) -> Option<ZoneData> {
    let soa = s.soa?;
    Some(ZoneData {
        zone_id: s.zone_id,
        name: s.name,
        serial: u32::try_from(s.serial).ok()?,
        soa: SoaData {
            primary_ns: soa.primary_ns,
            admin_email: soa.admin_email,
            refresh: soa.refresh,
            retry: soa.retry,
            expire: soa.expire,
            minimum: soa.minimum,
        },
        records: s
            .records
            .into_iter()
            .map(|r| RecordData {
                name: r.name,
                rtype: r.r#type,
                content: r.content,
                ttl: r.ttl,
                priority: r.priority,
            })
            .collect(),
    })
}
