//! Convergence with the Control Plane (docs/03 §4.1, docs/07):
//! - push: deltas from NATS (`magicdns.zone.delta`) applied as they arrive;
//! - pull: `CheckState` → `StreamZoneDeltas` (≤ 50 revisions) or `StreamZoneSnapshot`, periodically
//!   and whenever a push cannot be applied (gap, unknown zone, resync command);
//! - heartbeat with local serials, metrics and alerts, and certificate renewal;
//! - node config revisions (docs/16 B3) and RFC 2136 UPDATE forwarding (B4).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use magic_dns_core::store::{
    DeltaData, DeltaOutcome, RecordData, SoaData, Store, TransferData, TsigData, ZoneData, ZoneKind,
};
use magic_dns_proto::v1::node_command::Kind;
use magic_dns_proto::v1::node_service_client::NodeServiceClient;
use magic_dns_proto::v1::sync_service_client::SyncServiceClient;
use magic_dns_proto::v1::{
    CacheStats, CheckStateRequest, ConfigUpdated, HeartbeatRequest, NodeCommand, Record, Soa,
    StreamZoneDeltasRequest, StreamZoneSnapshotRequest, SyncAction, ZoneDelta, ZoneSerial,
    ZoneSnapshot,
};
use prost::Message;
use tokio::sync::{Notify, RwLock};
use tonic::codec::CompressionEncoding;
use tonic::transport::Channel;

use crate::config::SyncConfig;
use crate::identity::{self, Identity};

/// shortcut: one snapshot message per zone; zones above ~1M records need chunked snapshots (Onda 11).
const MAX_MESSAGE: usize = 256 << 20;
const DELTA_SUBJECT: &str = "magicdns.zone.delta";
const FILTER_SUBJECT: &str = "magicdns.filter.updated";
const VIEWS_SUBJECT: &str = "magicdns.views.updated";
const CONFIG_SUBJECT: &str = "magicdns.config.updated";
/// Node-local blob: view index → name (for `zone list --view` and `zone dump --view`).
const VIEW_NAMES_KEY: &str = "view_names";
/// Deadline of a forwarded UPDATE (docs/16 A3).
const UPDATE_DEADLINE: Duration = Duration::from_secs(5);

/// The registered node, for callers outside the sync tasks (UPDATE forwarding).
static NODE: OnceLock<Arc<Node>> = OnceLock::new();

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// View index → name as last sent by the Control Plane (`0` is always `default`).
#[must_use]
pub fn view_names(store: &Store) -> BTreeMap<u16, String> {
    let mut names: BTreeMap<u16, String> = store
        .local_blob(VIEW_NAMES_KEY)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    names.insert(magic_dns_core::store::DEFAULT_VIEW, "default".into());
    names
}

#[derive(Debug)]
pub struct Node {
    pub store: Arc<Store>,
    pub cfg: SyncConfig,
    pub storage: PathBuf,
    pub identity: RwLock<Identity>,
    pub filters: Arc<crate::filter::Filters>,
    pub resolver: Option<Arc<magic_dns_resolver::Resolver>>,
    /// Zone transfers and secondary zones (docs/12 §4).
    pub transfers: Arc<crate::xfr::Transfers>,
    /// Split-horizon views (docs/14 §1).
    pub views: Arc<crate::views::Views>,
    wake: Notify,
    /// Restart the NATS session (e.g. after certificate renewal).
    nats_reset: Notify,
    nats_up: AtomicBool,
    force_snapshot: AtomicBool,
    /// Unix time of the last successful reconciliation or applied delta (0 = never).
    last_sync: AtomicI64,
    /// Unix time of the last successful `CheckState` (0 = never): `sync_lag` alert.
    last_check: AtomicI64,
    /// Consecutive failed calls to the gateway: `gateway_unreachable` alert, replication panel.
    gateway_failures: AtomicU32,
    last_error: std::sync::Mutex<String>,
    /// Cluster of the node (from the heartbeat); empty = none.
    cluster_id: std::sync::Mutex<String>,
    started: Instant,
}

impl Node {
    #[must_use]
    #[allow(clippy::too_many_arguments)] // one Arc per subsystem the node drives
    pub fn new(
        store: Arc<Store>,
        cfg: SyncConfig,
        storage: PathBuf,
        identity: Identity,
        resolver: Option<Arc<magic_dns_resolver::Resolver>>,
        transfers: Arc<crate::xfr::Transfers>,
        filters: Arc<crate::filter::Filters>,
        views: Arc<crate::views::Views>,
    ) -> Arc<Self> {
        let node = Arc::new(Self {
            store,
            cfg,
            storage,
            identity: RwLock::new(identity),
            filters,
            resolver,
            transfers,
            views,
            wake: Notify::new(),
            nats_reset: Notify::new(),
            nats_up: AtomicBool::new(false),
            force_snapshot: AtomicBool::new(false),
            last_sync: AtomicI64::new(0),
            last_check: AtomicI64::new(0),
            gateway_failures: AtomicU32::new(0),
            last_error: std::sync::Mutex::new(String::new()),
            cluster_id: std::sync::Mutex::new(String::new()),
            started: Instant::now(),
        });
        let _ = NODE.set(Arc::clone(&node));
        node
    }

    pub fn last_check(&self) -> i64 {
        self.last_check.load(Ordering::Relaxed)
    }

    pub fn gateway_failures(&self) -> u32 {
        self.gateway_failures.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> String {
        self.last_error
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    pub fn cluster_id(&self) -> String {
        self.cluster_id
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Records the outcome of a call to the gateway.
    fn gateway_result<T>(&self, result: &anyhow::Result<T>) {
        match result {
            Ok(_) => self.gateway_failures.store(0, Ordering::Relaxed),
            Err(e) => {
                self.gateway_failures.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut last) = self.last_error.lock() {
                    *last = e.to_string();
                }
            }
        }
    }

    /// Drops cached recursive answers under a zone that changed (e.g. new forwarders), so clients
    /// do not keep getting answers from the old upstream until their TTL runs out.
    fn invalidate_cache(&self, zone: &str) {
        if let Some(resolver) = &self.resolver {
            let _ = crate::admin::flush_cache(resolver, zone);
        }
    }

    /// Asks the reconcile loop to run now (optionally re-downloading every zone).
    pub fn request_sync(&self, full_snapshot: bool) {
        if full_snapshot {
            self.force_snapshot.store(true, Ordering::Relaxed);
        }
        self.wake.notify_one();
    }

    pub fn nats_connected(&self) -> bool {
        self.nats_up.load(Ordering::Relaxed)
    }

    pub fn last_sync(&self) -> i64 {
        self.last_sync.load(Ordering::Relaxed)
    }

    fn mark_synced(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.last_sync
            .store(i64::try_from(now).unwrap_or(i64::MAX), Ordering::Relaxed);
    }

    pub(crate) async fn channel(&self) -> anyhow::Result<Channel> {
        identity::mtls_channel(&self.cfg, &*self.identity.read().await).await
    }
}

/// Periodic and on-demand reconciliation.
pub async fn reconcile_loop(node: Arc<Node>) {
    let base = Duration::from_secs(node.cfg.interval_secs.max(1));
    loop {
        let result = converge(&node).await;
        node.gateway_result(&result);
        match result {
            Ok(()) => node.mark_synced(),
            Err(e) => tracing::warn!(error = %e, "sync failed; will retry"),
        }
        let wait = if node.nats_up.load(Ordering::Relaxed) {
            base * 6
        } else {
            base
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = node.wake.notified() => {}
        }
    }
}

/// Keeps the view names of a complete view list (same rule as `Views::update`).
fn remember_view_names(node: &Node, defs: &[magic_dns_proto::v1::ViewDef]) {
    if !defs.iter().any(|d| d.name == "default") {
        return;
    }
    let names: BTreeMap<u16, String> = defs
        .iter()
        .filter_map(|d| Some((node.views.index_of(&d.view_id)?, d.name.clone())))
        .collect();
    if names == view_names(&node.store) {
        return;
    }
    if let Ok(json) = serde_json::to_vec(&names) {
        if let Err(e) = node.store.set_local_blob(VIEW_NAMES_KEY, Some(&json)) {
            tracing::warn!(error = %e, "view names not persisted");
        }
    }
}

async fn converge(node: &Node) -> anyhow::Result<()> {
    let mut client = SyncServiceClient::new(node.channel().await?)
        .accept_compressed(CompressionEncoding::Zstd)
        .send_compressed(CompressionEncoding::Zstd)
        .max_decoding_message_size(MAX_MESSAGE);
    let node_id = node.identity.read().await.node_id.clone();
    let local = local_serials(node).await?;
    let local_count = local.len();
    let zones = local
        .iter()
        .map(|(zone_id, serial)| ZoneSerial {
            zone_id: zone_id.clone(),
            serial: *serial,
        })
        .collect();
    let state = client
        .check_state(CheckStateRequest {
            node_id: node_id.clone(),
            zones,
        })
        .await?
        .into_inner();
    node.last_check.store(unix_now(), Ordering::Relaxed);

    // Node settings first (B3): ACL/RRL/listeners of the new revision apply before any zone work.
    crate::remote_config::sync(&mut client, &node.store, &node_id, state.config_revision).await;

    // Views before zones: a snapshot of a new view's zone must find its index and its CIDRs. An answer
    // without views comes from a Control Plane older than Onda 10: every zone is then in the default view.
    let views_known = !state.views.is_empty();
    node.views.update(&state.views);
    remember_view_names(node, &state.views);

    // Filters first and independently: a failure keeps the current engine and never blocks zones.
    if state.filter_revision != 0 && state.filter_revision != node.filters.revision() {
        if let Err(e) = node.filters.sync(&node.store, &mut client, &node_id).await {
            tracing::error!(revision = state.filter_revision, error = %e, "filter sync failed");
        }
    }

    let force = node.force_snapshot.swap(false, Ordering::Relaxed);
    let mut to_fetch = Vec::new();
    let mut to_delete = Vec::new();
    for zone in state.zones {
        let action = SyncAction::try_from(zone.action).unwrap_or(SyncAction::Unspecified);
        match action {
            SyncAction::Delete => to_delete.push(zone.zone_id),
            _ if force => to_fetch.push(zone.zone_id),
            SyncAction::Snapshot => to_fetch.push(zone.zone_id),
            SyncAction::Deltas => {
                let from = local
                    .iter()
                    .find(|(id, _)| *id == zone.zone_id)
                    .map_or(0, |(_, s)| *s);
                if !catch_up(node, &mut client, &node_id, &zone.zone_id, from).await {
                    to_fetch.push(zone.zone_id);
                }
            }
            SyncAction::UpToDate | SyncAction::Unspecified => {}
        }
    }

    // Safety latch: a Control Plane pointed at an empty/wrong database must not wipe the node.
    // With a single zone, deleting it is a normal operation; the latch protects real wipes.
    if local_count >= 2 && to_delete.len() == local_count {
        tracing::error!(
            zones = local_count,
            "refusing to delete every local zone; keeping data until manual intervention"
        );
    } else {
        for id in to_delete {
            delete_zone(node, id).await;
        }
    }
    if to_fetch.is_empty() {
        return Ok(());
    }

    let mut stream = client
        .stream_zone_snapshot(StreamZoneSnapshotRequest {
            node_id,
            zone_ids: to_fetch,
        })
        .await?
        .into_inner();
    // One bad zone must not block the others: log and continue zone by zone.
    while let Some(snapshot) = stream.message().await? {
        let (name, serial) = (snapshot.name.clone(), snapshot.serial);
        let Some(zone) = to_zone_data(snapshot, &node.views, views_known) else {
            tracing::error!(zone = %name, serial, "invalid snapshot or unknown view; skipped until the next sync");
            continue;
        };
        if zone.kind == ZoneKind::Slave {
            // Secondary: the Control Plane sends settings; the records come from the masters.
            node.transfers.set_secondary(&zone);
            tracing::info!(zone = %name, "secondary zone settings updated");
            continue;
        }
        let view = zone.view;
        match blocking(&node.store, move |s| s.replace_zone(&zone)).await? {
            Ok(()) => {
                node.invalidate_cache(&name);
                node.transfers.notify_targets(&name, view);
                tracing::info!(zone = %name, serial, "zone synced (snapshot)");
            }
            Err(e) => tracing::error!(zone = %name, serial, error = %e, "zone rejected"),
        }
    }
    Ok(())
}

/// Applies the deltas from `from` to the current serial. Returns `false` when a snapshot is needed.
async fn catch_up(
    node: &Node,
    client: &mut SyncServiceClient<Channel>,
    node_id: &str,
    zone_id: &str,
    from: u64,
) -> bool {
    let request = StreamZoneDeltasRequest {
        node_id: node_id.into(),
        zone_id: zone_id.into(),
        from_serial: from,
    };
    let Ok(response) = client.stream_zone_deltas(request).await else {
        return false;
    };
    let mut stream = response.into_inner();
    loop {
        match stream.message().await {
            Ok(Some(delta)) => {
                if !matches!(apply(node, delta).await, Some(DeltaOutcome::Applied)) {
                    return false;
                }
            }
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

/// Applies one delta; `None` when it could not be decoded or stored.
async fn apply(node: &Node, delta: ZoneDelta) -> Option<DeltaOutcome> {
    let store = &node.store;
    if delta.deleted {
        delete_zone(node, delta.zone_id).await;
        return Some(DeltaOutcome::Applied);
    }
    if delta.snapshot_required {
        // Signed zone (docs/12 §2.2): not applicable as a delta; the reconcile pulls a fresh snapshot.
        return Some(DeltaOutcome::UnknownZone);
    }
    let (zone_id, to, name) = (delta.zone_id.clone(), delta.to_serial, delta.name.clone());
    let view = node
        .store
        .zone_view(&zone_id)
        .unwrap_or(magic_dns_core::store::DEFAULT_VIEW);
    let data = to_delta_data(delta)?;
    match blocking(store, move |s| s.apply_delta(&data)).await {
        Ok(Ok(outcome)) => {
            if outcome == DeltaOutcome::Applied {
                node.invalidate_cache(&name);
                node.transfers.notify_targets(&name, view);
                tracing::info!(%zone_id, serial = to, "zone synced (delta)");
            }
            Some(outcome)
        }
        Ok(Err(e)) => {
            tracing::error!(%zone_id, error = %e, "delta rejected");
            None
        }
        Err(e) => {
            tracing::error!(%zone_id, error = %e, "delta task failed");
            None
        }
    }
}

async fn delete_zone(node: &Node, zone_id: String) {
    let store = &node.store;
    node.transfers.remove(&zone_id);
    // Name first: once deleted, the zone's names may be answered by recursion (or another zone).
    let name = store
        .list_zones()
        .ok()
        .and_then(|zones| zones.into_iter().find(|z| z.zone_id == zone_id))
        .map(|z| z.name);
    let id = zone_id.clone();
    match blocking(store, move |s| s.delete_zone(&id)).await {
        Ok(Ok(true)) => {
            if let Some(name) = name {
                node.invalidate_cache(&name);
            }
            tracing::info!(%zone_id, "zone removed");
        }
        Ok(Ok(false)) => {}
        Ok(Err(e)) => tracing::error!(%zone_id, error = %e, "zone delete failed"),
        Err(e) => tracing::error!(%zone_id, error = %e, "zone delete task failed"),
    }
}

/// Local zone serials as the Control Plane knows them: secondaries report the serial of their
/// Control Plane settings (their data serial comes from the master and would never match).
async fn local_serials(node: &Node) -> anyhow::Result<Vec<(String, u64)>> {
    let mut serials: std::collections::BTreeMap<String, u64> =
        blocking(&node.store, Store::zone_serials)
            .await??
            .into_iter()
            .map(|(id, s)| (id, u64::from(s)))
            .collect();
    serials.extend(node.transfers.cp_serials());
    Ok(serials.into_iter().collect())
}

/// RFC 2136 UPDATE (TSIG already verified by the node) forwarded to the Control Plane via the gateway
/// (`SyncService.ForwardUpdate`, docs/16 A3/B4). Any error = SERVFAIL to the client.
///
/// `node_id` is filled in here. The node never applies the change itself: it comes back as a delta.
///
/// # Errors
/// Not registered, gateway unreachable, deadline (5 s) or RPC failure.
#[allow(dead_code)] // called by workstream A (A3) during Onda 12
pub async fn forward_update(
    mut req: magic_dns_proto::v1::ForwardUpdateRequest,
) -> anyhow::Result<magic_dns_proto::v1::ForwardUpdateResponse> {
    let node = NODE
        .get()
        .ok_or_else(|| anyhow::anyhow!("node not registered with a Control Plane"))?;
    tokio::time::timeout(UPDATE_DEADLINE, async {
        req.node_id.clone_from(&node.identity.read().await.node_id);
        // shortcut: one mTLS connection per UPDATE (rare, operator-driven); pool it if UPDATE rates grow.
        let mut client = SyncServiceClient::new(node.channel().await?);
        Ok(client.forward_update(req).await?.into_inner())
    })
    .await
    .map_err(|_| anyhow::anyhow!("gateway deadline exceeded"))?
}

/// Heartbeat with local serials; renews the certificate when close to expiry.
pub async fn heartbeat_loop(node: Arc<Node>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(node.cfg.heartbeat_secs.max(1)));
    let mut last_status = String::new();
    loop {
        ticker.tick().await;
        let result = heartbeat(&node, &mut last_status).await;
        node.gateway_result(&result);
        if let Err(e) = result {
            tracing::warn!(error = %e, "heartbeat failed");
        }
        let current = node.identity.read().await.clone();
        match identity::renew_if_needed(&node.cfg, &node.storage, &current).await {
            Ok(Some(renewed)) => {
                *node.identity.write().await = renewed;
                node.nats_reset.notify_one();
                tracing::info!("node certificate renewed");
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "certificate renewal failed"),
        }
    }
}

fn cache_stats(resolver: Option<&magic_dns_resolver::Resolver>) -> CacheStats {
    let counters = crate::stats::STATS.snapshot();
    CacheStats {
        recursion_enabled: resolver.is_some(),
        entries: resolver.map_or(0, |r| r.cache().len()),
        hits: counters.cache_hits,
        misses: counters.cache_misses,
    }
}

async fn heartbeat(node: &Node, last_status: &mut String) -> anyhow::Result<()> {
    let zones = local_serials(node)
        .await?
        .into_iter()
        .map(|(zone_id, serial)| ZoneSerial { zone_id, serial })
        .collect();
    let mut client = NodeServiceClient::new(node.channel().await?);
    let answer = client
        .heartbeat(HeartbeatRequest {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_seconds: node.started.elapsed().as_secs(),
            zones,
            cache: Some(cache_stats(node.resolver.as_deref())),
            metrics: Some(crate::alerts::metrics()),
            alerts: crate::alerts::active(),
            config_revision: crate::remote_config::applied_revision(),
            filter_revision: node.filters.revision(),
            filter_warnings: node
                .filters
                .engine()
                .warnings()
                .iter()
                .take(20)
                .cloned()
                .collect(),
        })
        .await?
        .into_inner();
    if answer.status != *last_status {
        tracing::info!(status = %answer.status, "control plane status");
        *last_status = answer.status;
    }
    let changed = node.cluster_id.lock().is_ok_and(|mut c| {
        std::mem::replace(&mut *c, answer.cluster_id.clone()) != answer.cluster_id
    });
    if changed {
        // New cluster: resubscribe to its delta subject and pull what it may have missed (B2).
        tracing::info!(cluster_id = %answer.cluster_id, "cluster changed");
        node.nats_reset.notify_one();
        node.wake.notify_one();
    }
    Ok(())
}

/// A delta pushed over NATS: applied, or a pull when it cannot be (gap, unknown zone).
async fn apply_pushed(node: &Node, payload: &[u8]) {
    let Ok(delta) = ZoneDelta::decode(payload) else {
        tracing::warn!("undecodable delta ignored");
        return;
    };
    if matches!(apply(node, delta).await, Some(DeltaOutcome::Applied)) {
        node.mark_synced();
    } else {
        node.wake.notify_one();
    }
}

/// NATS subscriber (mTLS, subscribe-only): applies deltas and executes node commands.
pub async fn nats_loop(node: Arc<Node>) {
    loop {
        if let Err(e) = nats_session(&node).await {
            tracing::warn!(error = %e, "nats unavailable; falling back to polling");
        }
        node.nats_up.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn nats_session(node: &Arc<Node>) -> anyhow::Result<()> {
    let tls_dir = node.storage.join("tls");
    let node_id = node.identity.read().await.node_id.clone();
    let events = Arc::clone(node);
    // Certificate only: the server asks the gateway's auth callout, which returns a 300 s JWT allowing just
    // this node's subjects. On expiry the server drops the link and async-nats reconnects (fresh JWT) and
    // resubscribes; while the callout refuses (isolated node) it keeps retrying with backoff.
    let client = async_nats::ConnectOptions::new()
        // Shown in the server's /connz (operators and the E2E test find the node by it).
        .name(format!("magic-dnsd/{node_id}"))
        // async-nats reconnects by itself: track the link so polling speeds up while it is down.
        .event_callback(move |event| {
            let node = Arc::clone(&events);
            async move {
                match event {
                    async_nats::Event::Connected => node.nats_up.store(true, Ordering::Relaxed),
                    async_nats::Event::Disconnected => node.nats_up.store(false, Ordering::Relaxed),
                    _ => {}
                }
            }
        })
        .require_tls(true)
        .add_root_certificates(tls_dir.join("ca.pem"))
        .add_client_certificate(tls_dir.join("node.pem"), tls_dir.join("node.key"))
        .connect(&node.cfg.nats)
        .await?;
    let mut deltas = client.subscribe(DELTA_SUBJECT).await?;
    // Zones bound to the node's cluster are published on the cluster subject (B2).
    let cluster = node.cluster_id();
    let mut cluster_deltas = if cluster.is_empty() {
        None
    } else {
        Some(
            client
                .subscribe(format!("magicdns.cluster.{cluster}.zone.delta"))
                .await?,
        )
    };
    let mut config_updates = client.subscribe(CONFIG_SUBJECT).await?;
    let mut filter_updates = client.subscribe(FILTER_SUBJECT).await?;
    let mut view_updates = client.subscribe(VIEWS_SUBJECT).await?;
    let mut commands = client
        .subscribe(format!("magicdns.node.{node_id}.command"))
        .await?;
    node.nats_up.store(true, Ordering::Relaxed);
    tracing::info!(url = %node.cfg.nats, "nats connected");
    // Anything published while we were away is caught by a pull right now.
    node.wake.notify_one();

    loop {
        let cluster_next = async {
            match &mut cluster_deltas {
                Some(s) => s.next().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            // All subscriptions end together if the client is closed: `else` can't fire while nats_reset
            // is pending, so the main stream is the closure signal (nats_loop then starts a new session).
            message = deltas.next() => {
                let Some(message) = message else { anyhow::bail!("nats subscriptions closed") };
                apply_pushed(node, &message.payload).await;
            }
            Some(message) = cluster_next => apply_pushed(node, &message.payload).await,
            Some(message) = config_updates.next() => {
                // CheckState carries the revision and the reconcile fetches it (validated, cached).
                let revision = ConfigUpdated::decode(message.payload).map_or(0, |u| u.revision);
                if revision != crate::remote_config::applied_revision() {
                    node.wake.notify_one();
                }
            }
            Some(_) = view_updates.next() => {
                node.wake.notify_one(); // CheckState brings the new views
            }
            Some(_) = filter_updates.next() => {
                // The bundle is pulled by the reconciliation (with checksums): just wake it.
                node.wake.notify_one();
            }
            Some(message) = commands.next() => {
                let Ok(command) = NodeCommand::decode(message.payload) else {
                    tracing::warn!("undecodable node command ignored");
                    continue;
                };
                match command.kind() {
                    Kind::Resync => {
                        tracing::info!("resync requested by the Control Plane");
                        node.force_snapshot.store(true, Ordering::Relaxed);
                        node.wake.notify_one();
                    }
                    Kind::CacheFlush => {
                        if let Some(resolver) = &node.resolver {
                            match crate::admin::flush_cache(resolver, &command.domain) {
                                Ok(n) => tracing::info!(domain = %command.domain, removed = n, "cache flushed by the Control Plane"),
                                Err(e) => tracing::warn!(error = %e, "cache flush rejected"),
                            }
                        }
                    }
                    Kind::Unspecified => {}
                }
            }
            () = node.nats_reset.notified() => {
                tracing::info!("reconnecting to nats with the renewed certificate");
                return Ok(());
            }
        }
    }
}

/// LMDB writes are blocking: keep them off the async workers.
async fn blocking<T: Send + 'static>(
    store: &Arc<Store>,
    f: impl FnOnce(&Store) -> T + Send + 'static,
) -> anyhow::Result<T> {
    let store = Arc::clone(store);
    Ok(tokio::task::spawn_blocking(move || f(&store)).await?)
}

fn soa_data(soa: Soa) -> SoaData {
    SoaData {
        primary_ns: soa.primary_ns,
        admin_email: soa.admin_email,
        refresh: soa.refresh,
        retry: soa.retry,
        expire: soa.expire,
        minimum: soa.minimum,
    }
}

fn records(records: Vec<Record>) -> Vec<RecordData> {
    records
        .into_iter()
        .map(|r| RecordData {
            name: r.name,
            rtype: r.r#type,
            // DNSSEC records come as raw RDATA from the gateway's signer (docs/12 §2.2).
            content: if r.rdata.is_empty() {
                r.content
            } else {
                magic_dns_core::encode::generic_text(&r.rdata)
            },
            ttl: r.ttl,
            priority: r.priority,
        })
        .collect()
}

fn to_zone_data(
    s: ZoneSnapshot,
    views: &crate::views::Views,
    views_known: bool,
) -> Option<ZoneData> {
    // Never guess a view: an id the node has not mapped yet waits for the next CheckState.
    let view = if s.view_id.is_empty() || !views_known {
        magic_dns_core::store::DEFAULT_VIEW
    } else {
        views.index_of(&s.view_id)?
    };
    Some(ZoneData {
        view,
        zone_id: s.zone_id,
        name: s.name,
        serial: u32::try_from(s.serial).ok()?,
        soa: soa_data(s.soa?),
        records: records(s.records),
        kind: ZoneKind::parse(&s.r#type),
        forwarders: s.forwarders,
        transfer: transfer(s.transfer, s.update),
        tsig: s.tsig.map(tsig),
    })
}

/// Transfer settings plus the RFC 2136 UPDATE grants (docs/16 P1/A3).
fn transfer(
    t: Option<magic_dns_proto::v1::TransferConfig>,
    update: Option<magic_dns_proto::v1::UpdateConfig>,
) -> TransferData {
    let mut data = t
        .map(|t| TransferData {
            allow: t.allow,
            also_notify: t.also_notify,
            update: Vec::new(),
        })
        .unwrap_or_default();
    data.update = update
        .map(|u| u.grants)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|g| {
            Some(magic_dns_core::store::UpdateGrantData {
                key: tsig(g.key?),
                types: g.types,
                name_suffix: g.name_suffix,
            })
        })
        .collect();
    data
}

fn tsig(k: magic_dns_proto::v1::TsigKey) -> TsigData {
    TsigData {
        name: k.name,
        algorithm: k.algorithm,
        secret: k.secret,
    }
}

fn to_delta_data(d: ZoneDelta) -> Option<DeltaData> {
    Some(DeltaData {
        zone_id: d.zone_id,
        from_serial: u32::try_from(d.from_serial).ok()?,
        to_serial: u32::try_from(d.to_serial).ok()?,
        soa: soa_data(d.soa?),
        added: records(d.added),
        removed: records(d.removed),
        kind: ZoneKind::parse(&d.r#type),
        forwarders: d.forwarders,
        transfer: transfer(d.transfer, d.update),
        tsig: d.tsig.map(tsig),
    })
}
