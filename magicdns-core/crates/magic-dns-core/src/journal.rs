//! IXFR journal (docs/16 A2): per zone, the last revisions as `(removed, added)` record lists, written
//! by [`crate::store::Store`] in the same transaction that changes the zone.
//!
//! LMDB sub-DB `journal`: `zone_id + 0x00 + view (u16 BE) + from_serial (u64 BE)` → [`Entry`].
//! The chain `from → to` is followed by serial, never by key order (serials wrap, RFC 1982).

use std::collections::BTreeMap;

use crate::encode::rtype;
use crate::store::RRSet;

/// One record of a journal entry: owner as a reversed key (`com\0example\0www\0`), RDATA in wire form.
#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct Record {
    pub owner: Vec<u8>,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// One revision: `from_serial → to_serial`, with both SOAs (RFC 1995 §4 sequence framing).
#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct Entry {
    pub from_serial: u32,
    pub to_serial: u32,
    /// `(ttl, rdata)` of the SOA before and after.
    pub from_soa: (u32, Vec<u8>),
    pub to_soa: (u32, Vec<u8>),
    pub removed: Vec<Record>,
    pub added: Vec<Record>,
}

impl Entry {
    /// Approximate wire size (owner + fixed RR header + RDATA), for the per-zone byte cap.
    #[must_use]
    pub fn size(&self) -> usize {
        self.removed
            .iter()
            .chain(&self.added)
            .map(|r| r.owner.len() + 11 + r.rdata.len())
            .sum::<usize>()
            + self.from_soa.1.len()
            + self.to_soa.1.len()
    }
}

/// Prefix of every journal key of a zone.
#[must_use]
pub fn zone_prefix(zone_id: &str) -> Vec<u8> {
    [zone_id.as_bytes(), &[0]].concat()
}

/// Key of the entry starting at `from_serial`.
#[must_use]
pub fn key(zone_id: &str, view: u16, from_serial: u32) -> Vec<u8> {
    [
        zone_id.as_bytes(),
        &[0],
        &view.to_be_bytes(),
        &u64::from(from_serial).to_be_bytes(),
    ]
    .concat()
}

/// Record-level difference between two versions of a zone, keyed like `rrsets` (`prefix` = the part
/// of the key before the owner). SOA (framed by the entry) and the private ALIAS type are left out.
/// A TTL change is a removal of the old records plus an addition of the new ones (RFC 1995).
#[must_use]
pub fn diff(
    prefix: usize,
    old: &BTreeMap<Vec<u8>, RRSet>,
    new: &BTreeMap<Vec<u8>, RRSet>,
) -> (Vec<Record>, Vec<Record>) {
    let split = |key: &[u8]| -> Option<(Vec<u8>, u16)> {
        let owner = key.get(prefix..key.len().checked_sub(2)?)?;
        let code = u16::from_be_bytes([key[key.len() - 2], key[key.len() - 1]]);
        Some((owner.to_vec(), code))
    };
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let empty = RRSet {
        ttl: 0,
        rdatas: Vec::new(),
    };
    for key in old
        .keys()
        .chain(new.keys().filter(|k| !old.contains_key(*k)))
    {
        let Some((owner, code)) = split(key) else {
            continue;
        };
        if code == rtype::SOA || code == rtype::ALIAS {
            continue;
        }
        let (before, after) = (
            old.get(key).unwrap_or(&empty),
            new.get(key).unwrap_or(&empty),
        );
        let ttl_changed =
            !before.rdatas.is_empty() && !after.rdatas.is_empty() && before.ttl != after.ttl;
        let record = |set: &RRSet, rdata: &Vec<u8>| Record {
            owner: owner.clone(),
            rtype: code,
            ttl: set.ttl,
            rdata: rdata.clone(),
        };
        for r in before
            .rdatas
            .iter()
            .filter(|r| ttl_changed || !after.rdatas.contains(r))
        {
            removed.push(record(before, r));
        }
        for r in after
            .rdatas
            .iter()
            .filter(|r| ttl_changed || !before.rdatas.contains(r))
        {
            added.push(record(after, r));
        }
    }
    (removed, added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_lists_changed_records_and_ttl_changes() {
        let set = |ttl, rdatas: &[&[u8]]| RRSet {
            ttl,
            rdatas: rdatas.iter().map(|r| r.to_vec()).collect(),
        };
        let k = |owner: &[u8], code: u16| [b"pp".as_slice(), owner, &code.to_be_bytes()].concat();
        let old = BTreeMap::from([
            (k(b"a\0", 1), set(60, &[b"1", b"2"])),
            (k(b"b\0", 16), set(60, &[b"t"])),
            (k(b"\0", 6), set(60, &[b"soa1"])),
        ]);
        let new = BTreeMap::from([
            (k(b"a\0", 1), set(60, &[b"2", b"3"])),
            (k(b"b\0", 16), set(30, &[b"t"])),
            (k(b"c\0", 1), set(60, &[b"9"])),
            (k(b"\0", 6), set(60, &[b"soa2"])),
        ]);
        let (removed, added) = diff(2, &old, &new);
        let short = |v: &[Record]| -> Vec<(Vec<u8>, u16, Vec<u8>)> {
            v.iter()
                .map(|r| (r.owner.clone(), r.rtype, r.rdata.clone()))
                .collect()
        };
        assert_eq!(
            short(&removed),
            [
                (b"a\0".to_vec(), 1, b"1".to_vec()),
                (b"b\0".to_vec(), 16, b"t".to_vec())
            ]
        );
        assert_eq!(
            short(&added),
            [
                (b"a\0".to_vec(), 1, b"3".to_vec()),
                (b"b\0".to_vec(), 16, b"t".to_vec()),
                (b"c\0".to_vec(), 1, b"9".to_vec())
            ]
        );
        assert_eq!(added[1].ttl, 30, "TTL change = remove old + add new");
    }
}
