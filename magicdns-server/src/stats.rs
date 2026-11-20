//! Process-wide query counters (relaxed atomics: cheap on the hot path, exact enough for QPS).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use magic_dns_proto::v1::Counters;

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
};

impl Stats {
    pub fn cache_hit(&self) {
        self.cache_hits.fetch_add(1, Relaxed);
    }

    pub fn cache_miss(&self) {
        self.cache_misses.fetch_add(1, Relaxed);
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
        }
    }
}
