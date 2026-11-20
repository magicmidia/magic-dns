//! `PostgreSQL` `LISTEN/NOTIFY` → NATS (docs/07 §3–4): the Control Plane announces committed changes,
//! the gateway turns them into `ZoneDelta`/`NodeCommand` messages for the nodes.

use std::time::Duration;

use futures_util::StreamExt;
use magic_dns_proto::v1::node_command::Kind;
use magic_dns_proto::v1::{NodeCommand, ZoneDelta};
use prost::Message;
use serde::Deserialize;
use tokio_postgres::AsyncMessage;

use crate::snapshot;

pub const SUBJECT_ZONE_DELTA: &str = "magicdns.zone.delta";
pub const SUBJECT_FILTER_UPDATED: &str = "magicdns.filter.updated";
/// Views changed (docs/14 §1): nodes run `CheckState` to fetch them.
pub const SUBJECT_VIEWS_UPDATED: &str = "magicdns.views.updated";

#[derive(Debug, Deserialize)]
struct ZoneChanged {
    zone_id: String,
    serial: Option<i64>,
    #[serde(default)]
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct NodeCommandNotice {
    node_id: String,
    command: String,
    #[serde(default)]
    domain: Option<String>,
}

/// Runs forever: (re)connects to `PostgreSQL`, LISTENs and publishes to NATS.
pub async fn run(
    database_url: String,
    nats: async_nats::Client,
    kek: Option<std::sync::Arc<crate::secrets::Kek>>,
) {
    loop {
        if let Err(e) = listen(&database_url, &nats, kek.as_deref()).await {
            tracing::warn!(error = %e, "notification listener stopped; reconnecting");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn listen(
    database_url: &str,
    nats: &async_nats::Client,
    kek: Option<&crate::secrets::Kek>,
) -> anyhow::Result<()> {
    let (client, mut connection) =
        tokio_postgres::connect(database_url, tokio_postgres::NoTls).await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // The connection must be polled to deliver notifications; forward them to this task.
    let driver = tokio::spawn(async move {
        let mut messages = futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
        while let Some(message) = messages.next().await {
            match message {
                Ok(AsyncMessage::Notification(n)) => {
                    if tx
                        .send((n.channel().to_owned(), n.payload().to_owned()))
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "postgres connection error");
                    break;
                }
            }
        }
    });
    client
        .batch_execute(
            "LISTEN magicdns_zone_changed; LISTEN magicdns_node_command; LISTEN magicdns_filter_changed; LISTEN magicdns_views_changed",
        )
        .await?;
    tracing::info!("listening for zone changes");

    while let Some((channel, payload)) = rx.recv().await {
        let result = match channel.as_str() {
            "magicdns_zone_changed" => zone_changed(&client, nats, kek, &payload).await,
            "magicdns_node_command" => node_command(nats, &payload).await,
            "magicdns_filter_changed" => filter_changed(nats, &payload).await,
            "magicdns_views_changed" => nats
                .publish(SUBJECT_VIEWS_UPDATED, bytes::Bytes::new())
                .await
                .map_err(Into::into),
            _ => Ok(()),
        };
        if let Err(e) = result {
            // Lost deltas are tolerated: nodes reconcile through CheckState.
            tracing::error!(%channel, error = %e, "failed to publish notification");
        }
    }
    driver.abort();
    anyhow::bail!("notification stream ended")
}

async fn zone_changed(
    client: &tokio_postgres::Client,
    nats: &async_nats::Client,
    kek: Option<&crate::secrets::Kek>,
    payload: &str,
) -> anyhow::Result<()> {
    let notice: ZoneChanged = serde_json::from_str(payload)?;
    let delta = if notice.deleted {
        ZoneDelta {
            zone_id: notice.zone_id.clone(),
            deleted: true,
            ..Default::default()
        }
    } else {
        let serial = notice
            .serial
            .ok_or_else(|| anyhow::anyhow!("serial missing"))?;
        let rows = client
            .query(
                "SELECT zone_name, serial, snapshot FROM gw_v1_zone_revisions \
                 WHERE zone_id::text = $1 AND serial <= $2 ORDER BY serial DESC LIMIT 2",
                &[&notice.zone_id, &serial],
            )
            .await?;
        let Some(current) = rows.first() else {
            anyhow::bail!("revision {serial} of zone {} not found", notice.zone_id);
        };
        let previous = rows.get(1);
        let mut delta = snapshot::delta(
            &notice.zone_id,
            &current.get::<_, String>(0),
            previous.map_or(0, |p| u64::try_from(p.get::<_, i64>(1)).unwrap_or_default()),
            previous.map(|p| p.get(2)),
            u64::try_from(current.get::<_, i64>(1)).unwrap_or_default(),
            current.get(2),
        )?;
        delta.tsig = crate::services::delta_tsig(client, kek, &current.get(2)).await?;
        delta
    };
    nats.publish(SUBJECT_ZONE_DELTA, delta.encode_to_vec().into())
        .await?;
    tracing::info!(zone_id = %delta.zone_id, to = delta.to_serial, deleted = delta.deleted, "delta published");
    Ok(())
}

async fn node_command(nats: &async_nats::Client, payload: &str) -> anyhow::Result<()> {
    let notice: NodeCommandNotice = serde_json::from_str(payload)?;
    let kind = match notice.command.as_str() {
        "resync" => Kind::Resync,
        "cache_flush" => Kind::CacheFlush,
        other => anyhow::bail!("unknown node command {other}"),
    };
    let command = NodeCommand {
        kind: kind.into(),
        domain: notice.domain.unwrap_or_default(),
    };
    nats.publish(
        format!("magicdns.node.{}.command", notice.node_id),
        command.encode_to_vec().into(),
    )
    .await?;
    tracing::info!(node_id = %notice.node_id, command = %notice.command, "node command published");
    Ok(())
}

#[derive(Debug, Deserialize)]
struct FilterNotice {
    revision: u64,
}

async fn filter_changed(nats: &async_nats::Client, payload: &str) -> anyhow::Result<()> {
    let notice: FilterNotice = serde_json::from_str(payload)?;
    let update = magic_dns_proto::v1::FilterUpdated {
        revision: notice.revision,
    };
    nats.publish(SUBJECT_FILTER_UPDATED, update.encode_to_vec().into())
        .await?;
    tracing::info!(revision = notice.revision, "filter update published");
    Ok(())
}
