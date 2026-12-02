//! Process-wide query counters (relaxed atomics: cheap on the hot path, exact enough for QPS).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use magic_dns_proto::v1::Counters;

/// Latency of one answered query in µs (feeds the p50/p99 histogram).
/// shortcut: no-op until B7 adds the histogram.
#[allow(dead_code)] // called by workstream A during Onda 12
pub fn record_latency(_us: u32) {}

#[derive(Debug, Default)]
pub struct Stats {
    queries: AtomicU64,
    udp: AtomicU64,
    tcp: AtomicU64,
    ipv4: AtomicU64,
    ipv6: AtomicU64,
    rcodes: [AtomicU64; 6],
    other_rcode: AtomicU64,
    truncated: AtomicU64,
    dropped: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    dot: AtomicU64,
    doh: AtomicU64,
    doq: AtomicU64,
    rrl_limited: AtomicU64,
    dnssec_bogus: AtomicU64,
    updates: AtomicU64,
}

pub static STATS: Stats = Stats {
    queries: AtomicU64::new(0),
    udp: AtomicU64::new(0),
    tcp: AtomicU64::new(0),
    ipv4: AtomicU64::new(0),
    ipv6: AtomicU64::new(0),
    rcodes: [const { AtomicU64::new(0) }; 6],
    other_rcode: AtomicU64::new(0),
    truncated: AtomicU64::new(0),
    dropped: AtomicU64::new(0),
    cache_hits: AtomicU64::new(0),
    cache_misses: AtomicU64::new(0),
    dot: AtomicU64::new(0),
    doh: AtomicU64::new(0),
    doq: AtomicU64::new(0),
    rrl_limited: AtomicU64::new(0),
    dnssec_bogus: AtomicU64::new(0),
    updates: AtomicU64::new(0),
};

impl Stats {
    pub fn cache_hit(&self) {
        self.cache_hits.fetch_add(1, Relaxed);
    }

    pub fn cache_miss(&self) {
        self.cache_misses.fetch_add(1, Relaxed);
    }
}

/// Onda 12 counters (docs/16 §2.4, A10): A calls these at the points of use.
#[allow(dead_code)] // called by workstream A during Onda 12
impl Stats {
    /// One query received over DNS-over-TLS.
    pub fn dot_query(&self) {
        self.dot.fetch_add(1, Relaxed);
    }

    /// One query received over DNS-over-HTTPS.
    pub fn doh_query(&self) {
        self.doh.fetch_add(1, Relaxed);
    }

    /// One query received over DNS-over-QUIC.
    pub fn doq_query(&self) {
        self.doq.fetch_add(1, Relaxed);
    }

    /// One response dropped or slipped by RRL.
    pub fn rrl_limit(&self) {
        self.rrl_limited.fetch_add(1, Relaxed);
    }

    /// One answer that failed DNSSEC validation.
    pub fn dnssec_bogus_answer(&self) {
        self.dnssec_bogus.fetch_add(1, Relaxed);
    }

    /// One RFC 2136 UPDATE accepted.
    pub fn update_accepted(&self) {
        self.updates.fetch_add(1, Relaxed);
    }

    /// Records one query; `response` is the response written in place (`None` = dropped).
    pub fn record(&self, peer: &SocketAddr, tcp: bool, response: Option<&[u8]>) {
        self.queries.fetch_add(1, Relaxed);
        if tcp { &self.tcp } else { &self.udp }.fetch_add(1, Relaxed);
        if peer.is_ipv4() || peer.ip().to_canonical().is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        }
        .fetch_add(1, Relaxed);
        let Some(resp) = response.filter(|r| r.len() >= 4) else {
            self.dropped.fetch_add(1, Relaxed);
            return;
        };
        match self.rcodes.get(usize::from(resp[3] & 0x0F)) {
            Some(counter) => counter.fetch_add(1, Relaxed),
            None => self.other_rcode.fetch_add(1, Relaxed),
        };
        if resp[2] & 0x02 != 0 {
            self.truncated.fetch_add(1, Relaxed);
        }
    }

    pub fn snapshot(&self) -> Counters {
        let r = |i: usize| self.rcodes[i].load(Relaxed);
        Counters {
            queries: self.queries.load(Relaxed),
            udp: self.udp.load(Relaxed),
            tcp: self.tcp.load(Relaxed),
            ipv4: self.ipv4.load(Relaxed),
            ipv6: self.ipv6.load(Relaxed),
            noerror: r(0),
            formerr: r(1),
            servfail: r(2),
            nxdomain: r(3),
            refused: r(5),
            other_rcode: self.other_rcode.load(Relaxed) + r(4),
            truncated: self.truncated.load(Relaxed),
            dropped: self.dropped.load(Relaxed),
            cache_hits: self.cache_hits.load(Relaxed),
            cache_misses: self.cache_misses.load(Relaxed),
            // Filtering counters live in Filters; the admin API fills them in.
            blocked: 0,
            rewritten: 0,
            telemetry_dropped: 0,
            dot: self.dot.load(Relaxed),
            doh: self.doh.load(Relaxed),
            doq: self.doq.load(Relaxed),
            rrl_limited: self.rrl_limited.load(Relaxed),
            dnssec_bogus: self.dnssec_bogus.load(Relaxed),
            updates: self.updates.load(Relaxed),
        }
    }
}
