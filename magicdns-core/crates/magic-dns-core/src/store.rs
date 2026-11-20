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

/// Onda 2 serves a single (default) view; split-horizon arrives in Onda 10.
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
}

#[derive(Debug, Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct ZoneIndex {
    zone_key: Vec<u8>,
    serial: u32,
}

/// A zone as published by the Control Plane (text form, from the proto snapshot).
#[derive(Debug, Clone)]
pub struct ZoneData {
    pub zone_id: String,
    pub name: String,
    pub serial: u32,
    pub soa: SoaData,
    pub records: Vec<RecordData>,
}

#[derive(Debug, Clone)]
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
        let meta = env.create_database(&mut wtxn, Some("meta"))?;
        wtxn.commit()?;
        Ok(Self {
            env,
            zones,
            rrsets,
            meta,
        })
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
        sets.insert(
            Self::rrset_key_vec(&apex, &apex, rtype::SOA),
            RRSet {
                ttl: zone.soa.minimum,
                rdatas: vec![soa.clone()],
            },
        );
        for r in &zone.records {
            let (code, rdata) = encode::rdata(&r.rtype, &r.content, r.priority)?;
            let owner = reversed_key_from_text(&r.name);
            let set = sets
                .entry(Self::rrset_key_vec(&apex, &owner, code))
                .or_insert(RRSet {
                    ttl: r.ttl,
                    rdatas: Vec::new(),
                });
            set.ttl = set.ttl.min(r.ttl);
            set.rdatas.push(rdata);
        }

        let header = ZoneHeader {
            zone_id: zone.zone_id.clone(),
            serial: zone.serial,
            soa,
            negative_ttl: zone.soa.minimum,
        };

        let mut wtxn = self.env.write_txn()?;
        self.remove_zone(&mut wtxn, &zone.zone_id)?;
        let zone_key = zone_key(DEFAULT_VIEW, &apex);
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
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_zone_key(&mut buf, apex)?;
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
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_rrset_key(&mut buf, apex, name, Some(qtype))?;
        let bytes = self.rrsets.get(txn, &buf[..len]).ok()??;
        rkyv::access::<ArchivedRRSet, rancor::Error>(bytes).ok()
    }

    /// Whether the zone at `apex` has any `RRset` at `name` or below it (empty non-terminals exist).
    #[must_use]
    pub fn name_exists(&self, txn: &RoTxn<'_>, apex: &[u8], name: &[u8]) -> bool {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let Some(len) = Self::write_rrset_key(&mut buf, apex, name, None) else {
            return false;
        };
        self.rrsets
            .prefix_iter(txn, &buf[..len])
            .is_ok_and(|mut it| it.next().is_some())
    }

    fn write_zone_key(buf: &mut KeyBuf, apex: &[u8]) -> Option<usize> {
        let end = 2 + apex.len();
        buf.get_mut(..2)?
            .copy_from_slice(&DEFAULT_VIEW.to_be_bytes());
        buf.get_mut(2..end)?.copy_from_slice(apex);
        Some(end)
    }

    fn write_rrset_key(
        buf: &mut KeyBuf,
        apex: &[u8],
        name: &[u8],
        qtype: Option<u16>,
    ) -> Option<usize> {
        let mut end = Self::write_zone_key(buf, apex)?;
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

    fn rrset_key_vec(apex: &[u8], name: &[u8], qtype: u16) -> Vec<u8> {
        let mut buf: KeyBuf = [0; KEY_BUF];
        let len = Self::write_rrset_key(&mut buf, apex, name, Some(qtype)).unwrap_or(0);
        buf[..len].to_vec()
    }

    fn meta_key(zone_id: &str) -> Vec<u8> {
        [b"zone:".as_slice(), zone_id.as_bytes()].concat()
    }
}
