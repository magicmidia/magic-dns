//! L1 answer cache (docs/03 §5.2): W-TinyLFU (`moka`), sharded internally, keyed by a 64-bit hash of
//! (lowercase QNAME, QTYPE) so a lookup allocates nothing. Entries keep their records uncompressed in
//! wire format and are written straight into the client buffer with the remaining TTL.

use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use magic_dns_core::wire::{Owner, QueryMeta, ResponseWriter, Section, push_option};
use moka::sync::Cache;

use crate::Validation;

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
    /// DNSSEC status; RRSIG/NSEC/NSEC3 are kept as ordinary records and shown only to DO=1.
    pub dnssec: Validation,
    /// Extended DNS Error (RFC 8914) sent with this answer to EDNS clients (e.g. rebinding block).
    pub ede: Option<u16>,
}

/// EDNS option code of Extended DNS Errors (RFC 8914).
pub(crate) const EDE: u16 = 15;
const TYPE_RRSIG: u16 = 46;
const TYPE_NSEC: u16 = 47;
const TYPE_NSEC3: u16 = 50;

/// Records a DO=0 client must not see unless it asked for that type (RFC 4035 §3.2.1).
pub(crate) fn is_dnssec(rtype: u16) -> bool {
    matches!(rtype, TYPE_RRSIG | TYPE_NSEC | TYPE_NSEC3)
}

/// After `ResponseWriter::finish` (which clears the flags): echo CD, set AD, echo DO in the OPT
/// record (RFC 3225 §3) that ends the response. `query_flags` = byte 3 of the query.
pub(crate) fn set_dnssec_bits(
    buf: &mut [u8],
    len: usize,
    query_flags: u8,
    meta: &QueryMeta,
    ad: bool,
) {
    buf[3] |= (query_flags & 0x10) | if ad { 0x20 } else { 0 };
    if meta.edns.is_some_and(|e| e.dnssec_ok) {
        if let Some(flags) = len.checked_sub(4).and_then(|i| buf.get_mut(i)) {
            *flags |= 0x80;
        }
    }
}

/// How fresh an entry is when looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    /// Fresh, but past the prefetch threshold: answer now and refresh in the background.
    Prefetch,
    /// Expired but still within the serve-stale window (RFC 8767).
    Stale,
}

impl Entry {
    fn age(&self) -> u32 {
        u32::try_from(self.stored.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    /// Freshness with the default prefetch threshold (90% of the TTL elapsed).
    #[must_use]
    pub fn freshness(&self) -> Freshness {
        self.freshness_at(90)
    }

    /// `prefetch_percent`: share of the TTL elapsed after which a hit triggers a refresh
    /// (`[recursion] prefetch_percent`, 50–99); 0 disables prefetch.
    #[must_use]
    pub fn freshness_at(&self, prefetch_percent: u8) -> Freshness {
        let age = self.age();
        if age >= self.ttl {
            Freshness::Stale
        } else if prefetch_percent > 0
            && u64::from(age) * 100 >= u64::from(self.ttl) * u64::from(prefetch_percent)
        {
            Freshness::Prefetch
        } else {
            Freshness::Fresh
        }
    }

    /// Writes this entry as the response to the query in `buf` (header + question already there).
    /// `stale` answers carry a 30 s TTL (RFC 8767 §4).
    /// AD is set for a secure entry when the client sent DO=1 or AD=1.
    pub fn write(&self, buf: &mut [u8], meta: &QueryMeta, limit: usize, stale: bool) -> usize {
        let age = self.age();
        let query_flags = buf[3];
        let dnssec_ok = meta.edns.is_some_and(|e| e.dnssec_ok);
        let mut w = ResponseWriter::new(buf, meta, limit);
        w.set_recursion_available(true);
        w.set_rcode(self.rcode);
        for (section, recs) in [
            (Section::Answer, &self.answer),
            (Section::Authority, &self.authority),
            (Section::Additional, &self.additional),
        ] {
            for r in recs {
                if !dnssec_ok && is_dnssec(r.rtype) && r.rtype != self.qtype {
                    continue;
                }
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
        let len = w.finish();
        // A stale answer may outlive its RRSIGs: never vouch for it.
        let ad =
            self.dnssec == Validation::Secure && !stale && (dnssec_ok || query_flags & 0x20 != 0);
        set_dnssec_bits(buf, len, query_flags, meta, ad);
        match self.ede.filter(|_| meta.edns.is_some()) {
            // In place, inside the client's limit (no allocation on the hot path).
            Some(code) => push_option(buf, len, limit, EDE, &code.to_be_bytes()).unwrap_or(len),
            None => len,
        }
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

impl Entry {
    /// Approximate heap + inline size, for the cache's byte limit.
    #[must_use]
    pub fn approx_bytes(&self) -> u64 {
        let recs = |r: &[Rec]| {
            r.iter()
                .map(|r| size_of::<Rec>() + r.owner.len() + r.rdata.len())
                .sum::<usize>()
        };
        let bytes = size_of::<Self>()
            + self.qname.len()
            + recs(&self.answer)
            + recs(&self.authority)
            + recs(&self.additional);
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }
}

impl AnswerCache {
    /// `max_bytes` (0 = entry count only) also bounds the approximate size of the entries;
    /// `stale_window`: how long expired entries stay available for serve-stale.
    #[must_use]
    pub fn new(max_entries: u64, max_bytes: u64, stale_window: Duration) -> Self {
        let builder = Cache::builder().expire_after(StaleAware { stale_window });
        let inner = if max_bytes == 0 {
            builder.max_capacity(max_entries).build()
        } else {
            // One moka capacity bounds both: each entry weighs at least `max_bytes / max_entries`,
            // so the sum of weights stays under `max_bytes` and the count under ~`max_entries`.
            let floor = max_bytes / max_entries.max(1);
            builder
                .max_capacity(max_bytes)
                .weigher(move |_, e: &Arc<Entry>| {
                    u32::try_from(e.approx_bytes().max(floor)).unwrap_or(u32::MAX)
                })
                .build()
        };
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
            dnssec: Validation::Unchecked,
            ede: None,
        }
    }

    #[test]
    fn lookups_are_case_insensitive_and_flush_by_domain() {
        let cache = AnswerCache::new(100, 0, Duration::from_secs(60));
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
    fn byte_limit_bounds_the_cache() {
        let size = entry(b"\x01a\x00", 300).approx_bytes();
        // Room for ~10 entries by bytes, 1000 by count: bytes win.
        let cache = AnswerCache::new(1000, size * 10, Duration::from_secs(60));
        for i in 0..100u8 {
            cache.insert(entry(&[1, b'a' + i % 26, 1, i, 0], 300));
        }
        assert!(cache.len() <= 11, "{} entries", cache.len());
        // Plenty of bytes, 5 entries by count: the count wins.
        let cache = AnswerCache::new(5, size * 1000, Duration::from_secs(60));
        for i in 0..100u8 {
            cache.insert(entry(&[1, b'a' + i % 26, 1, i, 0], 300));
        }
        assert!(cache.len() <= 6, "{} entries", cache.len());
    }

    #[test]
    fn prefetch_threshold_follows_the_percent() {
        let mut e = entry(b"\x01a\x00", 100);
        e.stored = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .expect("clock");
        assert_eq!(e.freshness_at(50), Freshness::Prefetch);
        assert_eq!(e.freshness_at(61), Freshness::Fresh);
        assert_eq!(e.freshness_at(0), Freshness::Fresh, "prefetch off");
        e.stored = Instant::now()
            .checked_sub(Duration::from_secs(100))
            .expect("clock");
        assert_eq!(e.freshness_at(0), Freshness::Stale);
    }

    #[test]
    fn freshness_and_zero_ttl() {
        assert_eq!(entry(b"\x01a\x00", 300).freshness(), Freshness::Fresh);
        let cache = AnswerCache::new(10, 0, Duration::from_secs(1));
        cache.insert(entry(b"\x01a\x00", 0));
        assert!(
            cache.get(b"\x01a\x00", 1).is_none(),
            "TTL 0 is never cached"
        );
    }
}
