//! Filtering on the node (docs/10): the compiled engine lives behind an `ArcSwap` (lock-free reads on
//! the hot path), is rebuilt from LMDB at boot without the Control Plane (ADR-002) and is replaced
//! whenever the gateway publishes a new bundle revision.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use magic_dns_core::store::Store;
use magic_dns_filter::{Bundle, Client, DomainList, Engine};
use magic_dns_proto::v1::sync_service_client::SyncServiceClient;
use magic_dns_proto::v1::{GetFilterBundleRequest, StreamBlocklistRequest};
use sha2::{Digest, Sha256};
use tonic::transport::Channel;

const BUNDLE_KEY: &str = "bundle";

fn list_key(id: &str) -> String {
    format!("list:{id}")
}

#[derive(Debug, Default)]
pub struct Filters {
    engine: ArcSwap<Engine>,
    /// IPv4 → MAC from the kernel ARP table (only maintained while a policy targets MACs).
    arp: ArcSwap<HashMap<Ipv4Addr, [u8; 6]>>,
    pub blocked: AtomicU64,
    pub rewritten: AtomicU64,
    /// Node storage directory (RPZ list text, docs/16 A12).
    storage: PathBuf,
}

impl Filters {
    /// Rebuilds the engine stored in LMDB (empty engine when there is none or it is unusable).
    #[must_use]
    pub fn load(store: &Store, storage: &Path) -> Arc<Self> {
        let filters = Arc::new(Self {
            storage: storage.to_path_buf(),
            ..Self::default()
        });
        // Node-scoped rewrites (docs/16 C40) need the node id, known once registered.
        let node_id = crate::identity::Identity::load(storage)
            .ok()
            .flatten()
            .map(|i| i.node_id);
        match load_engine(store, node_id.as_deref()) {
            Ok(Some((mut engine, bundle))) => {
                engine.add_warnings(crate::rpz::warnings(&bundle, storage));
                let _ = crate::rpz::install(&bundle, storage);
                tracing::info!(
                    revision = engine.revision(),
                    policies = engine.policies(),
                    "filters loaded"
                );
                filters.engine.store(Arc::new(engine));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, "stored filter bundle unusable; filtering disabled until resync");
            }
        }
        filters
    }

    #[must_use]
    pub fn engine(&self) -> arc_swap::Guard<Arc<Engine>> {
        self.engine.load()
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.engine.load().revision()
    }

    /// The querying client as seen by the policies (MAC only when known through ARP).
    #[must_use]
    pub fn client<'a>(&self, ip: IpAddr, needs_mac: bool, id: Option<&'a str>) -> Client<'a> {
        let ip = ip.to_canonical();
        let mac = match ip {
            IpAddr::V4(v4) if needs_mac => self.arp.load().get(&v4).copied(),
            _ => None,
        };
        Client { ip, mac, id }
    }

    /// Fetches revision `target` from the gateway: bundle, then every list whose checksum changed.
    /// The running engine is only replaced once everything compiled and was stored.
    ///
    /// # Errors
    /// Gateway, checksum, compile or storage failures (the previous engine stays active).
    pub async fn sync(
        &self,
        store: &Arc<Store>,
        client: &mut SyncServiceClient<Channel>,
        node_id: &str,
    ) -> anyhow::Result<()> {
        let response = client
            .get_filter_bundle(GetFilterBundleRequest {
                node_id: node_id.into(),
            })
            .await?
            .into_inner();
        let mut bundle: Bundle = serde_json::from_str(&response.bundle_json)?;
        bundle.retain_node(Some(node_id));
        let rpz = bundle.rpz_export.is_some();
        let mut lists = HashMap::new();
        let mut puts = vec![(BUNDLE_KEY.to_string(), response.bundle_json.into_bytes())];
        let mut keep = vec![BUNDLE_KEY.to_string()];
        for entry in &bundle.blocklists {
            let key = list_key(&entry.id);
            // Decoding an 8 MB blob is CPU work: keep it off the async workers.
            let (s, k, sha) = (Arc::clone(store), key.clone(), entry.sha256.clone());
            let (dir, id) = (self.storage.clone(), entry.id.clone());
            let stored = tokio::task::spawn_blocking(move || {
                // RPZ export: the list text must be on disk too (the engine keeps only hashes).
                if rpz && !crate::rpz::has_text(&dir, &id, &sha) {
                    return None;
                }
                s.filter_blob(&k)
                    .ok()
                    .flatten()
                    .and_then(|b| DomainList::from_blob(&b))
                    .filter(|l| l.sha256 == sha)
            })
            .await?;
            let list = if let Some(list) = stored {
                list
            } else {
                let (list, lines) = fetch_list(client, node_id, &entry.id, &entry.sha256).await?;
                if rpz {
                    let (dir, id, sha) =
                        (self.storage.clone(), entry.id.clone(), entry.sha256.clone());
                    tokio::task::spawn_blocking(move || {
                        crate::rpz::save_text(&dir, &id, &sha, &lines)
                    })
                    .await??;
                }
                puts.push((key.clone(), list.to_blob()));
                list
            };
            keep.push(key);
            lists.insert(entry.id.clone(), Arc::new(list));
        }
        prune_missing_lists(&mut bundle, &lists);
        let mut engine = Engine::build(&bundle, &lists)?;
        let (dir, b) = (self.storage.clone(), bundle.clone());
        engine.add_warnings(
            tokio::task::spawn_blocking(move || crate::rpz::warnings(&b, &dir)).await?,
        );
        for warning in engine.warnings() {
            tracing::warn!(%warning, "filter rule");
        }
        let s = Arc::clone(store);
        tokio::task::spawn_blocking(move || s.update_filter_blobs(&puts, &keep)).await??;
        tracing::info!(
            revision = engine.revision(),
            policies = engine.policies(),
            lists = lists.len(),
            "filters updated"
        );
        self.engine.store(Arc::new(engine));
        let dir = self.storage.clone();
        if let Some(export) =
            tokio::task::spawn_blocking(move || crate::rpz::install(&bundle, &dir)).await?
        {
            crate::rpz::notify(&export);
        }
        Ok(())
    }

    /// Keeps the ARP view fresh while some policy targets MAC addresses (Linux only).
    pub async fn arp_loop(self: Arc<Self>) {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            if self.engine.load().needs_mac() {
                if let Ok(Ok(table)) = tokio::task::spawn_blocking(read_arp).await {
                    self.arp.store(Arc::new(table));
                }
            }
        }
    }
}

/// A policy referencing a list the Control Plane did not publish (not fetched yet, disabled) would
/// make the whole bundle unusable: drop the reference instead.
fn prune_missing_lists(bundle: &mut Bundle, lists: &HashMap<String, Arc<DomainList>>) {
    for policy in &mut bundle.policies {
        policy.blocklist_ids.retain(|id| {
            let known = lists.contains_key(id);
            if !known {
                tracing::warn!(policy = %policy.name, blocklist = %id, "blocklist not published; ignored");
            }
            known
        });
    }
}

async fn fetch_list(
    client: &mut SyncServiceClient<Channel>,
    node_id: &str,
    id: &str,
    expected_sha: &str,
) -> anyhow::Result<(DomainList, Vec<String>)> {
    let mut stream = client
        .stream_blocklist(StreamBlocklistRequest {
            node_id: node_id.into(),
            blocklist_id: id.into(),
        })
        .await?
        .into_inner();
    let mut lines = Vec::new();
    while let Some(chunk) = stream.message().await? {
        anyhow::ensure!(
            chunk.sha256 == expected_sha,
            "blocklist {id} changed while downloading"
        );
        lines.extend(chunk.lines);
    }
    let (id, expected) = (id.to_owned(), expected_sha.to_owned());
    // Hashing and sorting up to millions of entries: a blocking thread, not an async worker.
    tokio::task::spawn_blocking(move || {
        // Integrity: the normalized text (one entry per line, `\n`-terminated) must hash to the bundle's value.
        let mut hasher = Sha256::new();
        for line in &lines {
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
        }
        let actual = hex::encode(hasher.finalize());
        anyhow::ensure!(actual == expected, "blocklist {id}: checksum mismatch");
        tracing::info!(blocklist = %id, entries = lines.len(), "blocklist downloaded");
        let list = DomainList::compile(&expected, lines.iter().map(String::as_str));
        Ok((list, lines))
    })
    .await?
}

fn load_engine(store: &Store, node_id: Option<&str>) -> anyhow::Result<Option<(Engine, Bundle)>> {
    let Some(json) = store.filter_blob(BUNDLE_KEY)? else {
        return Ok(None);
    };
    let mut bundle: Bundle = serde_json::from_slice(&json)?;
    bundle.retain_node(node_id);
    let mut lists = HashMap::new();
    for entry in &bundle.blocklists {
        if let Some(list) = store
            .filter_blob(&list_key(&entry.id))?
            .and_then(|b| DomainList::from_blob(&b))
        {
            lists.insert(entry.id.clone(), Arc::new(list));
        }
    }
    prune_missing_lists(&mut bundle, &lists);
    Ok(Some((Engine::build(&bundle, &lists)?, bundle)))
}

/// Minute of the UTC week for the schedules.
#[must_use]
pub fn now_week_minute() -> u16 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    magic_dns_filter::week_minute(secs)
}

#[cfg(target_os = "linux")]
fn read_arp() -> std::io::Result<HashMap<Ipv4Addr, [u8; 6]>> {
    // IP address  HW type  Flags  HW address  Mask  Device
    let text = std::fs::read_to_string("/proc/net/arp")?;
    Ok(text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let ip = cols.first()?.parse().ok()?;
            let mut mac = [0u8; 6];
            let mut parts = cols.get(3)?.split(':');
            for b in &mut mac {
                *b = u8::from_str_radix(parts.next()?, 16).ok()?;
            }
            (mac != [0; 6]).then_some((ip, mac))
        })
        .collect())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)] // same signature as the Linux reader
fn read_arp() -> std::io::Result<HashMap<Ipv4Addr, [u8; 6]>> {
    Ok(HashMap::new())
}

/// Lists kept locally (for `filter stats`): id → (entries, sha256).
#[must_use]
pub fn stored_lists(store: &Store) -> Vec<(String, u64, String)> {
    let Ok(Some(json)) = store.filter_blob(BUNDLE_KEY) else {
        return Vec::new();
    };
    let Ok(bundle) = serde_json::from_slice::<Bundle>(&json) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    bundle
        .blocklists
        .into_iter()
        .filter(|l| seen.insert(l.id.clone()))
        .map(|l| (l.id, l.entries, l.sha256))
        .collect()
}
