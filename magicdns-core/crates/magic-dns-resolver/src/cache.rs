//! L1 answer cache (docs/03 §5.2): W-TinyLFU (`moka`), sharded internally, keyed by a 64-bit hash of
//! (lowercase QNAME, QTYPE) so a lookup allocates nothing. Entries keep their records uncompressed in
//! wire format and are written straight into the client buffer with the remaining TTL.

use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use magic_dns_core::wire::{Owner, QueryMeta, ResponseWriter, Section};
use moka::sync::Cache;

/// One cached resource record (owner and RDATA uncompressed, names lowercase).
#[derive(Debug, Clone)]
pub struct Rec {
    pub owner: Box<[u8]>,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Box<[u8]>,
}

/// A cached response (positive or negative).
#[derive(Debug)]
pub struct Entry {
    /// Lowercase wire QNAME (collision check for the 64-bit key).
    pub qname: Box<[u8]>,
    pub qtype: u16,
    pub rcode: u8,
    pub answer: Vec<Rec>,
    pub authority: Vec<Rec>,
    pub additional: Vec<Rec>,
    pub stored: Instant,
    /// Lifetime in seconds (min TTL of the answer, or negative TTL).
    pub ttl: u32,
    /// A background refresh is running (one per entry, set on the hot path without a lock).
    pub prefetching: AtomicBool,
}

/// How fresh an entry is when looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Fresh, but under 10% of its TTL left: answer now and refresh in the background.
    Prefetch,
    /// Expired but still within the serve-stale window (RFC 8767).
    Stale,
}

impl Entry {
    fn age(&self) -> u32 {
        u32::try_from(self.stored.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn freshness(&self) -> Freshness {
        let age = self.age();
        if age >= self.ttl {
            Freshness::Stale
        } else if u64::from(self.ttl - age) * 10 < u64::from(self.ttl) {
            Freshness::Prefetch
        } else {
            Freshness::Fresh
        }
    }

    /// Writes this entry as the response to the query in `buf` (header + question already there).
    /// `stale` answers carry a 30 s TTL (RFC 8767 §4).
    pub fn write(&self, buf: &mut [u8], meta: &QueryMeta, limit: usize, stale: bool) -> usize {
        let age = self.age();
        let mut w = ResponseWriter::new(buf, meta, limit);
        w.set_recursion_available(true);
        w.set_rcode(self.rcode);
        for (section, recs) in [
            (Section::Answer, &self.answer),
            (Section::Authority, &self.authority),
            (Section::Additional, &self.additional),
        ] {
            for r in recs {
                let ttl = if stale { 30 } else { r.ttl.saturating_sub(age) };
                let owner = if r.owner.eq_ignore_ascii_case(&self.qname) {
                    Owner::Question(0)
                } else {
                    Owner::Wire(&r.owner)
                };
                if !w.push(section, owner, r.rtype, ttl, &r.rdata) && section != Section::Additional
                {
                    break;
                }
            }
        }
        w.finish()
    }
}

#[derive(Debug, Clone)]
pub struct AnswerCache {
    inner: Cache<u64, Arc<Entry>>,
    hasher: std::collections::hash_map::RandomState,
}

/// Case-insensitive hash of (QNAME, QTYPE), computed on the stack.
fn key(hasher: &std::collections::hash_map::RandomState, qname: &[u8], qtype: u16) -> u64 {
    let mut h = hasher.build_hasher();
    for b in qname {
        h.write_u8(b.to_ascii_lowercase());
    }
    h.write_u16(qtype);
    h.finish()
}

impl AnswerCache {
    /// `stale_window`: how long expired entries stay available for serve-stale.
    #[must_use]
    pub fn new(max_entries: u64, stale_window: Duration) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_entries)
            .expire_after(StaleAware { stale_window })
            .build();
        Self {
            inner,
            hasher: std::collections::hash_map::RandomState::new(),
        }
    }

    #[must_use]
    pub fn get(&self, qname: &[u8], qtype: u16) -> Option<Arc<Entry>> {
        let entry = self.inner.get(&key(&self.hasher, qname, qtype))?;
        (entry.qtype == qtype && entry.qname.eq_ignore_ascii_case(qname)).then_some(entry)
    }

    #[allow(clippy::must_use_candidate)] // callers may store without using the returned handle
    pub fn insert(&self, entry: Entry) -> Arc<Entry> {
        let entry = Arc::new(entry);
        if entry.ttl > 0 {
            self.inner.insert(
                key(&self.hasher, &entry.qname, entry.qtype),
                Arc::clone(&entry),
            );
        }
        entry
    }

    /// Removes everything (`domain = None`) or every entry whose QNAME is `domain` or below it.
    pub fn flush(&self, domain: Option<&[u8]>) -> u64 {
        let d = domain.map(<[u8]>::to_ascii_lowercase);
        let mut removed = 0;
        for (k, e) in &self.inner {
            if d.as_deref().is_none_or(|d| ends_with_name(&e.qname, d)) {
                self.inner.invalidate(&*k);
                removed += 1;
            }
        }
        self.inner.run_pending_tasks();
        removed
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.inner.run_pending_tasks();
        self.inner.entry_count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `name` is `domain` or a subdomain of it (wire form, lowercase).
fn ends_with_name(name: &[u8], domain: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    if !name.ends_with(domain) {
        return false;
    }
    let start = name.len() - domain.len();
    // The suffix must begin at a label boundary.
    let mut pos = 0;
    while pos < start {
        pos += 1 + usize::from(name[pos]);
    }
    pos == start
}

#[derive(Debug)]
struct StaleAware {
    stale_window: Duration,
}

impl moka::Expiry<u64, Arc<Entry>> for StaleAware {
    fn expire_after_create(&self, _: &u64, value: &Arc<Entry>, _: Instant) -> Option<Duration> {
        Some(Duration::from_secs(u64::from(value.ttl)) + self.stale_window)
    }

    /// A refresh (prefetch) replaces the entry: its lifetime restarts too.
    fn expire_after_update(
        &self,
        _: &u64,
        value: &Arc<Entry>,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        Some(Duration::from_secs(u64::from(value.ttl)) + self.stale_window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(qname: &[u8], ttl: u32) -> Entry {
        Entry {
            qname: qname.into(),
            qtype: 1,
            rcode: 0,
            answer: vec![Rec {
                owner: qname.into(),
                rtype: 1,
                ttl,
                rdata: vec![192, 0, 2, 1].into(),
            }],
            authority: vec![],
            additional: vec![],
            stored: Instant::now(),
            ttl,
            prefetching: AtomicBool::new(false),
        }
    }

    #[test]
    fn lookups_are_case_insensitive_and_flush_by_domain() {
        let cache = AnswerCache::new(100, Duration::from_secs(60));
        cache.insert(entry(b"\x03www\x07example\x03com\x00", 300));
        cache.insert(entry(b"\x03www\x05other\x03net\x00", 300));
        assert!(cache.get(b"\x03WWW\x07example\x03com\x00", 1).is_some());
        assert!(cache.get(b"\x03www\x07example\x03com\x00", 28).is_none());
        assert_eq!(cache.flush(Some(b"\x07example\x03com\x00")), 1);
        assert!(cache.get(b"\x03www\x05other\x03net\x00", 1).is_some());
        assert!(!ends_with_name(
            b"\x03xexample\x03com\x00",
            b"\x07example\x03com\x00"
        ));
    }

    #[test]
    fn freshness_and_zero_ttl() {
        assert_eq!(entry(b"\x01a\x00", 300).freshness(), Freshness::Fresh);
        let cache = AnswerCache::new(10, Duration::from_secs(1));
        cache.insert(entry(b"\x01a\x00", 0));
        assert!(
            cache.get(b"\x01a\x00", 1).is_none(),
            "TTL 0 is never cached"
        );
    }
}
