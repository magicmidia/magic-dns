//! Local LMDB storage of a node (docs/03 §3, ADR-002).
//!
//! Sub-databases:
//! - `zones`:  `view (u16 BE) + reversed apex` → [`ZoneHeader`]
//! - `rrsets`: `view (u16 BE) + reversed apex + 0x01 + reversed owner + qtype (u16 BE)` → [`RRSet`]
//!   (RDATA pre-encoded). Keys are scoped by zone: a parent and its child zone never collide.
//! - `meta`:   `zone:<zone_id>` → [`ZoneIndex`] (zone key + serial)
//!
//! Values are rkyv archives read in place (zero-copy) under a read transaction.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;

use heed::types::Bytes;
use heed::{Database, Env, EnvOpenOptions, RoTxn};
use rkyv::rancor;

use crate::encode::{self, EncodeError, rtype};
use crate::name::{MAX_NAME, reversed_key_from_text};

/// The default view (docs/14 §1): always present, the fallback of every other view.
pub const DEFAULT_VIEW: u16 = 0;

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct RRSet {
    pub ttl: u32,
    pub rdatas: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct ZoneHeader {
    pub zone_id: String,
    pub serial: u32,
    /// SOA RDATA, served in answers and in the authority section of negative responses.
    pub soa: Vec<u8>,
    /// TTL of negative answers: min(SOA TTL, MINIMUM) (RFC 2308 §5).
    pub negative_ttl: u32,
    /// [`ZoneKind`] as `u8` (archived enums are not worth the extra rkyv surface here).
    pub kind: u8,
    /// Destinations of `forward`/`stub` zones, masters of `slave` zones (docs/09 formats).
    pub forwarders: Vec<String>,
    /// Signed by the gateway (has a DNSKEY `RRset` at the apex; docs/12 §2).
    pub signed: bool,
    /// NSEC3 parameters when the zone uses NSEC3 (from its NSEC3PARAM).
    pub nsec3: Option<Nsec3Param>,
    /// Sorted denial-of-existence index: NSEC owners (reversed keys) or raw NSEC3 hashes.
    pub denial: Vec<Vec<u8>>,
    /// AXFR/IXFR allowed from these CIDRs (docs/12 §4).
    pub xfr_allow: Vec<String>,
    /// NOTIFY targets on every new serial.
    pub also_notify: Vec<String>,
    pub tsig: Option<TsigData>,
}

#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct Nsec3Param {
    pub iterations: u16,
    pub salt: Vec<u8>,
}

/// TSIG key of a zone's transfers/NOTIFY (docs/12 §4).
#[derive(
    Debug, Clone, Default, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
pub struct TsigData {
    pub name: String,
    pub algorithm: String,
    pub secret: Vec<u8>,
}

/// Transfer settings of a native zone (docs/12 §4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferData {
    pub allow: Vec<String>,
    pub also_notify: Vec<String>,
}

/// How a zone is served (docs/09).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ZoneKind {
    /// Authoritative from LMDB.
    #[default]
    Native = 0,
    /// Conditional forwarding (RD=1) to `forwarders`.
    Forward = 1,
    /// Non-recursive queries (RD=0) to the zone's authoritative `forwarders`.
    Stub = 2,
    /// Secondary: pulled by AXFR from `forwarders` (masters) by the node itself, served authoritatively.
    Slave = 3,
}

impl ZoneKind {
    /// Parses the snapshot `type` (`""`/unknown → native).
    #[must_use]
    pub fn parse(kind: &str) -> Self {
        match kind {
            "forward" => Self::Forward,
            "stub" => Self::Stub,
            "slave" => Self::Slave,
            _ => Self::Native,
        }
    }

    /// Kind of a stored header byte (flag bits such as [`KIND_ALIAS_FREE`] are ignored).
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        match v & !KIND_ALIAS_FREE {
            1 => Self::Forward,
            2 => Self::Stub,
            3 => Self::Slave,
            _ => Self::Native,
        }
    }
}

/// Flag bit of [`ZoneHeader::kind`]: the zone is known to hold no ALIAS, so A/AAAA answers skip the
/// ALIAS lookups. A flag (not a new field) keeps the on-disk layout: headers written before it lack
/// the bit and simply keep the extra lookups until their next revision.
pub const KIND_ALIAS_FREE: u8 = 0x80;

/// NSEC3 iterations above this are not served as signed (RFC 9276 §3.2: validators treat them as
/// insecure, and every negative answer would cost that many SHA-1 rounds on the node).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

impl ArchivedZoneHeader {
    /// Whether the zone may hold an ALIAS (unknown for headers stored before the flag existed).
    #[must_use]
    pub fn may_have_alias(&self) -> bool {
        self.kind & KIND_ALIAS_FREE == 0
    }
}

/// On-disk layout version; a mismatch wipes the local copy (the Control Plane re-sends it).
const FORMAT_VERSION: &[u8] = b"4";

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct ZoneIndex {
    zone_key: Vec<u8>,
    serial: u32,
}

/// A zone as published by the Control Plane (text form, from the proto snapshot).
#[derive(Debug, Clone, Default)]
pub struct ZoneData {
    pub zone_id: String,
    pub name: String,
    pub serial: u32,
    pub soa: SoaData,
    pub records: Vec<RecordData>,
    pub kind: ZoneKind,
    pub forwarders: Vec<String>,
    pub transfer: TransferData,
    pub tsig: Option<TsigData>,
    /// Split-horizon view index (docs/14 §1; 0 = default), assigned by the node.
    pub view: u16,
}

/// `(owner FQDN, type code, RRset)` as listed by the admin API.
pub type OwnedRRSet = (String, u16, RRSet);

/// One local zone as listed by the admin API.
#[derive(Debug, Clone)]
pub struct ZoneListing {
    pub zone_id: String,
    pub name: String,
    pub serial: u32,
    pub rrsets: usize,
    /// Split-horizon view index (0 = default).
    pub view: u16,
}

/// Raw NSEC3 hash from an owner name's first label (lowercase base32hex, RFC 5155 §3.3).
fn nsec3_hash_label(owner: &str) -> Vec<u8> {
    let label = owner.split('.').next().unwrap_or_default();
    let (mut out, mut buffer, mut bits) = (Vec::with_capacity(20), 0u32, 0u32);
    for c in label.bytes() {
        let value = match c.to_ascii_lowercase() {
            d @ b'0'..=b'9' => d - b'0',
            l @ b'a'..=b'v' => l - b'a' + 10,
            _ => return Vec::new(),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).unwrap_or_default());
        }
    }
    out
}

/// Sorted, deduplicated denial index (NSEC3 hashes win when the zone has NSEC3PARAM).
fn denial_index(
    nsec3: bool,
    mut nsec_owners: Vec<Vec<u8>>,
    mut hashes: Vec<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let mut index = if nsec3 {
        std::mem::take(&mut hashes)
    } else {
        std::mem::take(&mut nsec_owners)
    };
    index.retain(|h| !h.is_empty());
    index.sort();
    index.dedup();
    index
}

/// com\0example\0www\0 → www.example.com.
fn text_from_reversed(key: &[u8]) -> String {
    let labels: Vec<String> = key
        .split(|b| *b == 0)
        .filter(|l| !l.is_empty())
        .rev()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    format!("{}.", labels.join("."))
}

/// Incremental change between two consecutive published serials (text form, from the proto).
#[derive(Debug, Clone, Default)]
pub struct DeltaData {
    pub zone_id: String,
    pub from_serial: u32,
    pub to_serial: u32,
    pub soa: SoaData,
    pub added: Vec<RecordData>,
    pub removed: Vec<RecordData>,
    pub kind: ZoneKind,
    pub forwarders: Vec<String>,
    pub transfer: TransferData,
    pub tsig: Option<TsigData>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaOutcome {
    /// Applied, or already at/after `to_serial` (idempotent).
    Applied,
    /// Local serial is not `from_serial`: the node must catch up via `StreamZoneDeltas` or a snapshot.
    Stale { local_serial: u32 },
    /// The zone is not on this node: fetch a snapshot.
    UnknownZone,
}

#[derive(Debug, Clone, Default)]
pub struct SoaData {
    pub primary_ns: String,
    pub admin_email: String,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone)]
pub struct RecordData {
    pub name: String,
    pub rtype: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Lmdb(#[from] heed::Error),
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error("serialization: {0}")]
    Archive(String),
}

impl From<rancor::Error> for StoreError {
    fn from(e: rancor::Error) -> Self {
        Self::Archive(e.to_string())
    }
}

/// (owner key, type code, TTL, RDATA) of a record encoded for storage.
type EncodedRecord = (Vec<u8>, u16, u32, Vec<u8>);

/// Stack buffer for hot-path keys (view + name + type).
pub type KeyBuf = [u8; KEY_BUF];

/// Separates the zone apex from the owner in `rrsets` keys. 0x01 never starts an LDH label, so a
/// zone's keys are one contiguous range (`apex + 0x01 ..apex + 0x02`) disjoint from child zones.
const ZONE_SEP: u8 = 0x01;
const KEY_BUF: usize = 2 + MAX_NAME + 1 + MAX_NAME + 2;

fn zone_key(view: u16, name_key: &[u8]) -> Vec<u8> {
    [&view.to_be_bytes()[..], name_key].concat()
}

#[derive(Debug, Clone)]
pub struct Store {
    env: Env,
    zones: Database<Bytes, Bytes>,
    rrsets: Database<Bytes, Bytes>,
    meta: Database<Bytes, Bytes>,
    /// Filtering state (docs/10 §4): `bundle` (JSON) and `list:<id>` (compiled list blobs).
    filters: Database<Bytes, Bytes>,
}

impl Store {
    /// Opens (or creates) the LMDB environment in `dir`.
    ///
    /// # Errors
    /// LMDB errors (permissions, map size).
    pub fn open(dir: &Path, map_size: usize) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir).map_err(heed::Error::Io)?;
        // SAFETY: heed requires the caller to guarantee the file is not opened twice in this process
        // nor modified by other processes outside LMDB's locking. The daemon opens its data dir once
        // at startup and owns it exclusively (approved exception to `unsafe_code = "deny"`).
        #[allow(unsafe_code)]
        let env = unsafe {
            EnvOpenOptions::new()
                .map_size(map_size)
                .max_dbs(4)
                .open(dir)?
        };
        let mut wtxn = env.write_txn()?;
        let zones = env.create_database(&mut wtxn, Some("zones"))?;
        let rrsets = env.create_database(&mut wtxn, Some("rrsets"))?;
        let meta: Database<Bytes, Bytes> = env.create_database(&mut wtxn, Some("meta"))?;
        let filters: Database<Bytes, Bytes> = env.create_database(&mut wtxn, Some("filters"))?;
        if meta.get(&wtxn, b"format")? != Some(FORMAT_VERSION) {
            filters.clear(&mut wtxn)?;
            zones.clear(&mut wtxn)?;
            rrsets.clear(&mut wtxn)?;
            meta.clear(&mut wtxn)?;
            meta.put(&mut wtxn, b"format", FORMAT_VERSION)?;
        }
        wtxn.commit()?;
        Ok(Self {
            env,
            zones,
            rrsets,
            meta,
            filters,
        })
    }

    /// Small node-local state kept next to the zones (e.g. secondary-zone settings), by key.
    ///
    /// # Errors
    /// LMDB errors.
    pub fn local_blob(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let rtxn = self.env.read_txn()?;
        Ok(self
            .meta
            .get(&rtxn, format!("local:{key}").as_bytes())?
            .map(<[u8]>::to_vec))
    }

    /// Writes (Some) or deletes (None) a node-local blob.
    ///
    /// # Errors
    /// LMDB errors.
    pub fn set_local_blob(&self, key: &str, value: Option<&[u8]>) -> Result<(), StoreError> {
        let mut wtxn = self.env.write_txn()?;
        let key = format!("local:{key}");
        match value {
            Some(v) => self.meta.put(&mut wtxn, key.as_bytes(), v)?,
            None => {
                self.meta.delete(&mut wtxn, key.as_bytes())?;
            }
        }
        wtxn.commit()?;
        Ok(())
    }
    /// A filtering blob (`bundle` or `list:<id>`).
    ///
    /// # Errors
    /// LMDB errors.
    pub fn filter_blob(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let rtxn = self.env.read_txn()?;
        Ok(self.filters.get(&rtxn, key.as_bytes())?.map(<[u8]>::to_vec))
    }

    /// Atomically writes `puts` and removes every key not in `keep` (lists of older bundles).
    /// Unchanged lists are neither in `puts` nor rewritten: a rule edit costs a few KB, not the lists.
    ///
    /// # Errors
    /// LMDB errors; on error nothing changes.
    pub fn update_filter_blobs(
        &self,
        puts: &[(String, Vec<u8>)],
        keep: &[String],
    ) -> Result<(), StoreError> {
        let mut wtxn = self.env.write_txn()?;
        let stale: Vec<Vec<u8>> = self
            .filters
            .iter(&wtxn)?
            .filter_map(Result::ok)
            .map(|(key, _)| key.to_vec())
            .filter(|key| !keep.iter().any(|k| k.as_bytes() == key.as_slice()))
            .collect();
        for key in stale {
            self.filters.delete(&mut wtxn, &key)?;
        }
        for (key, value) in puts {
            self.filters.put(&mut wtxn, key.as_bytes(), value)?;
        }
        wtxn.commit()?;
        Ok(())
    }

    /// # Errors
    /// LMDB errors.
    pub fn read_txn(&self) -> Result<RoTxn<'_, heed::WithTls>, StoreError> {
        Ok(self.env.read_txn()?)
    }

    /// Atomically replaces a zone with a new published revision (single write transaction).
    ///
    /// # Errors
    /// Content that does not encode, or LMDB errors. On error nothing is written.
    #[allow(clippy::too_many_lines)] // encode → derive header flags → one write transaction
    pub fn replace_zone(&self, zone: &ZoneData) -> Result<(), StoreError> {
        let apex = reversed_key_from_text(&zone.name);
        let soa = encode::soa_rdata(
            &zone.soa.primary_ns,
            &zone.soa.admin_email,
            zone.serial,
            [
                zone.soa.refresh,
                zone.soa.retry,
                zone.soa.expire,
                zone.soa.minimum,
            ],
        )?;

        // Group records into RRsets; RDATA encoding happens before any write.
        let mut sets: BTreeMap<Vec<u8>, RRSet> = BTreeMap::new();
        let (mut signed, mut nsec3, mut nsec_owners, mut nsec3_hashes) =
            (false, None, Vec::new(), Vec::new());
        let mut alias_free = true;
        sets.insert(
            Self::rrset_key_vec(zone.view, &apex, &apex, rtype::SOA),
            RRSet {
                ttl: zone.soa.minimum,
                rdatas: vec![soa.clone()],
            },
        );
        for r in &zone.records {
            let (code, rdata) = encode::rdata(&r.rtype, &r.content, r.priority)?;
            let owner = reversed_key_from_text(&r.name);
            match code {
                // Only the signer's DNSKEYs (RFC 3597 form) mark a zone as signed; a typed one does not.
                48 if owner == apex && r.content.starts_with("\\# ") => signed = true,
                47 => nsec_owners.push(owner.clone()),
                50 => nsec3_hashes.push(nsec3_hash_label(&r.name)),
                51 if owner == apex && rdata.len() >= 5 => {
                    let salt_len = usize::from(rdata[4]);
                    nsec3 = Some(Nsec3Param {
                        iterations: u16::from_be_bytes([rdata[2], rdata[3]]),
                        salt: rdata.get(5..5 + salt_len).unwrap_or_default().to_vec(),
                    });
                }
                rtype::ALIAS => alias_free = false,
                _ => {}
            }
            let set = sets
                .entry(Self::rrset_key_vec(zone.view, &apex, &owner, code))
                .or_insert(RRSet {
                    ttl: r.ttl,
                    rdatas: Vec::new(),
                });
            set.ttl = set.ttl.min(r.ttl);
            set.rdatas.push(rdata);
        }

        // Too many NSEC3 iterations (e.g. a secondary zone from a foreign signer): the zone stays signed (RRSIGs
        // keep validating) but negative answers carry no NSEC3 proof — each would cost that many SHA-1 rounds.
        if nsec3
            .as_ref()
            .is_some_and(|p| p.iterations > MAX_NSEC3_ITERATIONS)
        {
            tracing::warn!(
                zone = %zone.name,
                iterations = nsec3.as_ref().map_or(0, |p| p.iterations),
                "NSEC3 iterations above {MAX_NSEC3_ITERATIONS}: negative answers served without NSEC3 proofs (ask the signer to lower them)"
            );
            nsec3_hashes = Vec::new();
        }
        let header = ZoneHeader {
            zone_id: zone.zone_id.clone(),
            serial: zone.serial,
            soa,
            negative_ttl: zone.soa.minimum,
            // Only authoritative kinds carry the flag (forward/stub never reach the ALIAS check, and an older
            // binary reading the flag would mistake them for native).
            kind: zone.kind as u8
                | if alias_free && matches!(zone.kind, ZoneKind::Native | ZoneKind::Slave) {
                    KIND_ALIAS_FREE
                } else {
                    0
                },
            forwarders: zone.forwarders.clone(),
            signed,
            denial: if signed {
                denial_index(nsec3.is_some(), nsec_owners, nsec3_hashes)
            } else {
                Vec::new()
            },
            nsec3,
            xfr_allow: zone.transfer.allow.clone(),
            also_notify: zone.transfer.also_notify.clone(),
            tsig: zone.tsig.clone(),
        };

        let mut wtxn = self.env.write_txn()?;
        self.remove_zone(&mut wtxn, &zone.zone_id)?;
        let zone_key = zone_key(zone.view, &apex);
        // A zone renamed/recreated under a new id may still occupy this apex.
        self.clear_zone_range(&mut wtxn, &zone_key)?;
        for (key, set) in &sets {
            self.rrsets
                .put(&mut wtxn, key, &rkyv::to_bytes::<rancor::Error>(set)?)?;
        }
        self.zones.put(
            &mut wtxn,
            &zone_key,
            &rkyv::to_bytes::<rancor::Error>(&header)?,
        )?;
        let index = ZoneIndex {
            zone_key,
            serial: zone.serial,
        };
        self.meta.put(
            &mut wtxn,
            &Self::meta_key(&zone.zone_id),
            &rkyv::to_bytes::<rancor::Error>(&index)?,
        )?;
        wtxn.commit()?;
        Ok(())
    }

    /// Applies an incremental change between two consecutive published serials in one write
    /// transaction. Only touches the `RRsets` named in the delta, the SOA and the zone header.
    ///
    /// # Errors
    /// Content that does not encode, or LMDB errors. On error nothing is written.
    #[allow(clippy::too_many_lines)] // one write transaction: checks, RRsets, SOA, header, index
    pub fn apply_delta(&self, delta: &DeltaData) -> Result<DeltaOutcome, StoreError> {
        let soa = encode::soa_rdata(
            &delta.soa.primary_ns,
            &delta.soa.admin_email,
            delta.to_serial,
            [
                delta.soa.refresh,
                delta.soa.retry,
                delta.soa.expire,
                delta.soa.minimum,
            ],
        )?;
        // Encode everything before opening the write transaction.
        let encode_all = |records: &[RecordData]| -> Result<Vec<EncodedRecord>, StoreError> {
            records
                .iter()
                .map(|r| {
                    let (code, rdata) = encode::rdata(&r.rtype, &r.content, r.priority)?;
                    Ok((reversed_key_from_text(&r.name), code, r.ttl, rdata))
                })
                .collect()
        };
        let removed = encode_all(&delta.removed)?;
        let added = encode_all(&delta.added)?;

        let mut wtxn = self.env.write_txn()?;
        let meta_key = Self::meta_key(&delta.zone_id);
        let Some(bytes) = self.meta.get(&wtxn, &meta_key)? else {
            return Ok(DeltaOutcome::UnknownZone);
        };
        let index = rkyv::from_bytes::<ZoneIndex, rancor::Error>(bytes)?;
        if index.serial >= delta.to_serial {
            return Ok(DeltaOutcome::Applied);
        }
        if index.serial != delta.from_serial {
            return Ok(DeltaOutcome::Stale {
                local_serial: index.serial,
            });
        }
        let view = u16::from_be_bytes([index.zone_key[0], index.zone_key[1]]);
        let apex = index.zone_key[2..].to_vec();
        // Still ALIAS-free only if it was and the delta adds none (removals never clear the doubt).
        let alias_free = self
            .zones
            .get(&wtxn, &index.zone_key)?
            .and_then(|b| rkyv::access::<ArchivedZoneHeader, rancor::Error>(b).ok())
            .is_some_and(|h| !h.may_have_alias())
            && !added.iter().any(|(_, code, _, _)| *code == rtype::ALIAS);

        for (owner, code, _, rdata) in &removed {
            let key = Self::rrset_key_vec(view, &apex, owner, *code);
            if let Some(mut set) = self.load_rrset(&wtxn, &key)? {
                set.rdatas.retain(|r| r != rdata);
                self.store_rrset(&mut wtxn, &key, &set)?;
            }
        }
        for (owner, code, ttl, rdata) in added {
            let key = Self::rrset_key_vec(view, &apex, &owner, code);
            let mut set = self.load_rrset(&wtxn, &key)?.unwrap_or(RRSet {
                ttl,
                rdatas: Vec::new(),
            });
            set.ttl = ttl; // RRset TTL is uniform (RFC 2181 §5.2), enforced by the Control Plane
            if !set.rdatas.contains(&rdata) {
                set.rdatas.push(rdata);
            }
            self.store_rrset(&mut wtxn, &key, &set)?;
        }

        let soa_key = Self::rrset_key_vec(view, &apex, &apex, rtype::SOA);
        self.store_rrset(
            &mut wtxn,
            &soa_key,
            &RRSet {
                ttl: delta.soa.minimum,
                rdatas: vec![soa.clone()],
            },
        )?;
        let header = ZoneHeader {
            zone_id: delta.zone_id.clone(),
            serial: delta.to_serial,
            soa,
            negative_ttl: delta.soa.minimum,
            kind: delta.kind as u8
                | if alias_free && matches!(delta.kind, ZoneKind::Native | ZoneKind::Slave) {
                    KIND_ALIAS_FREE
                } else {
                    0
                },
            forwarders: delta.forwarders.clone(),
            // Deltas only exist for unsigned zones (signed ones always travel as snapshots).
            signed: false,
            nsec3: None,
            denial: Vec::new(),
            xfr_allow: delta.transfer.allow.clone(),
            also_notify: delta.transfer.also_notify.clone(),
            tsig: delta.tsig.clone(),
        };
        self.zones.put(
            &mut wtxn,
            &index.zone_key,
            &rkyv::to_bytes::<rancor::Error>(&header)?,
        )?;
        let index = ZoneIndex {
            zone_key: index.zone_key,
            serial: delta.to_serial,
        };
        self.meta.put(
            &mut wtxn,
            &meta_key,
            &rkyv::to_bytes::<rancor::Error>(&index)?,
        )?;
        wtxn.commit()?;
        Ok(DeltaOutcome::Applied)
    }

    fn load_rrset(&self, txn: &RoTxn<'_>, key: &[u8]) -> Result<Option<RRSet>, StoreError> {
        match self.rrsets.get(txn, key)? {
            Some(bytes) => Ok(Some(rkyv::from_bytes::<RRSet, rancor::Error>(bytes)?)),
            None => Ok(None),
        }
    }

    fn store_rrset(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        key: &[u8],
        set: &RRSet,
    ) -> Result<(), StoreError> {
        if set.rdatas.is_empty() {
            self.rrsets.delete(wtxn, key)?;
        } else {
            self.rrsets
                .put(wtxn, key, &rkyv::to_bytes::<rancor::Error>(set)?)?;
        }
        Ok(())
    }

    /// Local zones with their `RRset` counts (administration, not the hot path).
    ///
    /// # Errors
    /// LMDB or archive errors.
    pub fn list_zones(&self) -> Result<Vec<ZoneListing>, StoreError> {
        let rtxn = self.read_txn()?;
        let mut out = Vec::new();
        for item in self.meta.prefix_iter(&rtxn, b"zone:")? {
            let (key, value) = item?;
            let index = rkyv::from_bytes::<ZoneIndex, rancor::Error>(value)?;
            let apex = &index.zone_key[2..];
            let start = [index.zone_key.as_slice(), &[ZONE_SEP]].concat();
            let rrsets = self.rrsets.prefix_iter(&rtxn, &start)?.count();
            out.push(ZoneListing {
                zone_id: String::from_utf8_lossy(&key[5..]).into_owned(),
                name: text_from_reversed(apex),
                serial: index.serial,
                rrsets,
                view: u16::from_be_bytes([index.zone_key[0], index.zone_key[1]]),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.view.cmp(&b.view)));
        Ok(out)
    }

    /// Every `RRset` of the zone named `zone` as `(owner, type, ttl, rdatas)`; `None` if not local.
    ///
    /// # Errors
    /// LMDB or archive errors.
    pub fn zone_rrsets(&self, zone: &str) -> Result<Option<Vec<OwnedRRSet>>, StoreError> {
        self.zone_rrsets_in(DEFAULT_VIEW, zone)
    }

    /// [`Self::zone_rrsets`] of the zone in `view`.
    ///
    /// # Errors
    /// LMDB or archive errors.
    pub fn zone_rrsets_in(
        &self,
        view: u16,
        zone: &str,
    ) -> Result<Option<Vec<OwnedRRSet>>, StoreError> {
        let apex = reversed_key_from_text(zone);
        let rtxn = self.read_txn()?;
        if self.zone_header_in(&rtxn, view, &apex).is_none() {
            return Ok(None);
        }
        let start = [zone_key(view, &apex).as_slice(), &[ZONE_SEP]].concat();
        let mut out = Vec::new();
        for item in self.rrsets.prefix_iter(&rtxn, &start)? {
            let (key, value) = item?;
            let (owner, qtype) = key[start.len()..].split_at(key.len() - start.len() - 2);
            let qtype = u16::from_be_bytes([qtype[0], qtype[1]]);
            out.push((
                text_from_reversed(owner),
                qtype,
                rkyv::from_bytes::<RRSet, rancor::Error>(value)?,
            ));
        }
        Ok(Some(out))
    }

    /// Removes a zone. Returns whether it existed.
    ///
    /// # Errors
    /// LMDB errors.
    pub fn delete_zone(&self, zone_id: &str) -> Result<bool, StoreError> {
        let mut wtxn = self.env.write_txn()?;
        let existed = self.remove_zone(&mut wtxn, zone_id)?;
        wtxn.commit()?;
        Ok(existed)
    }

    fn remove_zone(&self, wtxn: &mut heed::RwTxn<'_>, zone_id: &str) -> Result<bool, StoreError> {
        let meta_key = Self::meta_key(zone_id);
        let Some(bytes) = self.meta.get(wtxn, &meta_key)? else {
            return Ok(false);
        };
        let index = rkyv::from_bytes::<ZoneIndex, rancor::Error>(bytes)?;
        self.clear_zone_range(wtxn, &index.zone_key)?;
        self.zones.delete(wtxn, &index.zone_key)?;
        self.meta.delete(wtxn, &meta_key)?;
        Ok(true)
    }

    /// Deletes every `RRset` of one zone: the key range `zone_key + 0x01 .. zone_key + 0x02`.
    fn clear_zone_range(
        &self,
        wtxn: &mut heed::RwTxn<'_>,
        zone_key: &[u8],
    ) -> Result<(), StoreError> {
        let start = [zone_key, &[ZONE_SEP]].concat();
        let end = [zone_key, &[ZONE_SEP + 1]].concat();
        let range = (
            Bound::Included(start.as_slice()),
            Bound::Excluded(end.as_slice()),
        );
        self.rrsets.delete_range(wtxn, &range)?;
        Ok(())
    }

    /// View index a local zone is stored under (`None` if the zone is not local).
    #[must_use]
    pub fn zone_view(&self, zone_id: &str) -> Option<u16> {
        let rtxn = self.read_txn().ok()?;
        let bytes = self.meta.get(&rtxn, &Self::meta_key(zone_id)).ok()??;
        let index = rkyv::access::<ArchivedZoneIndex, rancor::Error>(bytes).ok()?;
        Some(u16::from_be_bytes([
            *index.zone_key.first()?,
            *index.zone_key.get(1)?,
        ]))
    }

    /// `(zone_id, serial)` of every local zone (sent in `CheckState`).
    ///
    /// # Errors
    /// LMDB or archive errors.
    pub fn zone_serials(&self) -> Result<Vec<(String, u32)>, StoreError> {
        let rtxn = self.read_txn()?;
        let mut out = Vec::new();
        for item in self.meta.prefix_iter(&rtxn, b"zone:")? {
            let (key, value) = item?;
            let index = rkyv::access::<ArchivedZoneIndex, rancor::Error>(value)?;
            out.push((
                String::from_utf8_lossy(&key[5..]).into_owned(),
                index.serial.to_native(),
            ));
        }
        Ok(out)
    }

    /// Zone header at `apex` (hot path; zero-copy).
    #[must_use]
    pub fn zone_header<'t>(
        &self,
        txn: &'t RoTxn<'_>,
        apex: &[u8],
    ) -> Option<&'t ArchivedZoneHeader> {
        self.zone_header_in(txn, DEFAULT_VIEW, apex)
    }

    /// Zone header at `apex` in `view` (hot path; zero-copy).
    #[must_use]
    pub fn zone_header_in<'t>(
        &self,
        txn: &'t RoTxn<'_>,
        view: u16,
        apex: &[u8],
    ) -> Option<&'t ArchivedZoneHeader> {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_zone_key(&mut buf, view, apex)?;
        let bytes = self.zones.get(txn, &buf[..len]).ok()??;
        rkyv::access::<ArchivedZoneHeader, rancor::Error>(bytes).ok()
    }

    /// `RRset` of the zone at `apex`, owner `name`, type `qtype` (hot path; zero-copy).
    #[must_use]
    pub fn rrset<'t>(
        &self,
        txn: &'t RoTxn<'_>,
        apex: &[u8],
        name: &[u8],
        qtype: u16,
    ) -> Option<&'t ArchivedRRSet> {
        self.rrset_in(txn, DEFAULT_VIEW, apex, name, qtype)
    }

    /// [`Self::rrset`] in `view`.
    #[must_use]
    pub fn rrset_in<'t>(
        &self,
        txn: &'t RoTxn<'_>,
        view: u16,
        apex: &[u8],
        name: &[u8],
        qtype: u16,
    ) -> Option<&'t ArchivedRRSet> {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_rrset_key(&mut buf, view, apex, name, Some(qtype))?;
        let bytes = self.rrsets.get(txn, &buf[..len]).ok()??;
        rkyv::access::<ArchivedRRSet, rancor::Error>(bytes).ok()
    }

    /// Whether the zone at `apex` has any `RRset` at `name` or below it (empty non-terminals exist).
    #[must_use]
    pub fn name_exists(&self, txn: &RoTxn<'_>, apex: &[u8], name: &[u8]) -> bool {
        self.name_exists_in(txn, DEFAULT_VIEW, apex, name)
    }

    /// [`Self::name_exists`] in `view`.
    #[must_use]
    pub fn name_exists_in(&self, txn: &RoTxn<'_>, view: u16, apex: &[u8], name: &[u8]) -> bool {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let Some(len) = Self::write_rrset_key(&mut buf, view, apex, name, None) else {
            return false;
        };
        self.rrsets
            .prefix_iter(txn, &buf[..len])
            .is_ok_and(|mut it| it.next().is_some())
    }

    fn write_zone_key(buf: &mut KeyBuf, view: u16, apex: &[u8]) -> Option<usize> {
        let end = 2 + apex.len();
        buf.get_mut(..2)?.copy_from_slice(&view.to_be_bytes());
        buf.get_mut(2..end)?.copy_from_slice(apex);
        Some(end)
    }

    fn write_rrset_key(
        buf: &mut KeyBuf,
        view: u16,
        apex: &[u8],
        name: &[u8],
        qtype: Option<u16>,
    ) -> Option<usize> {
        let mut end = Self::write_zone_key(buf, view, apex)?;
        *buf.get_mut(end)? = ZONE_SEP;
        end += 1;
        buf.get_mut(end..end + name.len())?.copy_from_slice(name);
        end += name.len();
        if let Some(t) = qtype {
            buf.get_mut(end..end + 2)?.copy_from_slice(&t.to_be_bytes());
            end += 2;
        }
        Some(end)
    }

    fn rrset_key_vec(view: u16, apex: &[u8], name: &[u8], qtype: u16) -> Vec<u8> {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_rrset_key(&mut buf, view, apex, name, Some(qtype)).unwrap_or(0);
        buf[..len].to_vec()
    }

    fn meta_key(zone_id: &str) -> Vec<u8> {
        [b"zone:".as_slice(), zone_id.as_bytes()].concat()
    }
}
