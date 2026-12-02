//! Process-wide query counters (relaxed atomics: cheap on the hot path, exact enough for QPS).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use magic_dns_proto::v1::Counters;

/// Sub-buckets per power of two in the quantile histogram (~19% wide: p50/p99 within one bucket).
const SUB_BITS: u32 = 2;
/// 1 µs up to 2^26 µs (~67 s); slower answers land in the last bucket.
pub const LATENCY_BUCKETS: usize = 26 << SUB_BITS;
/// `magicdns_query_duration_seconds` bucket bounds (docs/16 B7), in µs.
pub const PROM_BOUNDS_US: [u32; 14] = [
    50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000,
];

/// Lock-free latency histogram: log-scale buckets for quantiles plus the fixed Prometheus buckets.
#[derive(Debug)]
pub struct Latency {
    buckets: [AtomicU64; LATENCY_BUCKETS],
    prom: [AtomicU64; PROM_BOUNDS_US.len() + 1],
    sum_us: AtomicU64,
}

pub static LATENCY: Latency = Latency {
    buckets: [const { AtomicU64::new(0) }; LATENCY_BUCKETS],
    prom: [const { AtomicU64::new(0) }; PROM_BOUNDS_US.len() + 1],
    sum_us: AtomicU64::new(0),
};

/// Quantile bucket of a latency in µs.
fn bucket(us: u32) -> usize {
    let us = us.max(1);
    let octave = us.ilog2();
    let sub = if octave >= SUB_BITS {
        (us >> (octave - SUB_BITS)) & ((1 << SUB_BITS) - 1)
    } else {
        0
    };
    usize::try_from((octave << SUB_BITS) + sub)
        .unwrap_or(usize::MAX)
        .min(LATENCY_BUCKETS - 1)
}

/// Exclusive upper bound (µs) of a quantile bucket.
fn bucket_upper(index: usize) -> u64 {
    let sub_bits = SUB_BITS as usize;
    let (octave, sub) = (index >> sub_bits, index & ((1 << sub_bits) - 1));
    if octave < sub_bits {
        return 1 << (octave + 1);
    }
    (1u64 << octave) + ((sub as u64 + 1) << (octave - sub_bits))
}

impl Latency {
    /// Hot path: three relaxed atomic adds.
    pub fn record(&self, us: u32) {
        self.buckets[bucket(us)].fetch_add(1, Relaxed);
        self.prom[PROM_BOUNDS_US.partition_point(|&b| b < us)].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(u64::from(us), Relaxed);
    }

    /// Quantile buckets as counted so far (diff two snapshots for a time window).
    pub fn snapshot(&self) -> Vec<u64> {
        self.buckets.iter().map(|b| b.load(Relaxed)).collect()
    }

    /// Prometheus buckets (non-cumulative, last = +Inf) and the sum in µs.
    pub fn prometheus(&self) -> (Vec<u64>, u64) {
        (
            self.prom.iter().map(|b| b.load(Relaxed)).collect(),
            self.sum_us.load(Relaxed),
        )
    }
}

/// `q` (0–1) quantile of bucket counts, as the bucket's upper bound in µs (0 = no samples).
#[must_use]
pub fn quantile(counts: &[u64], q: f64) -> u32 {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0;
    }
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )] // rank among sample counts: far more precision than a latency needs
    let rank = ((q * total as f64).ceil() as u64).clamp(1, total);
    let mut seen = 0;
    for (i, c) in counts.iter().enumerate() {
        seen += c;
        if seen >= rank {
            return u32::try_from(bucket_upper(i)).unwrap_or(u32::MAX);
        }
    }
    u32::MAX
}

/// Latency of one answered query in µs (feeds the p50/p99 histogram and `/metrics`).
#[allow(dead_code)] // called by workstream A at the points of A10
pub fn record_latency(us: u32) {
    LATENCY.record(us);
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_ordered_and_contain_their_values() {
        for us in [
            1u32, 2, 3, 4, 5, 7, 8, 100, 140, 999, 1_000, 65_535, 10_000_000,
        ] {
            let i = bucket(us);
            assert!(
                u64::from(us) < bucket_upper(i),
                "{us} below the upper bound of {i}"
            );
            if i > 0 {
                assert!(
                    u64::from(us) >= bucket_upper(i - 1),
                    "{us} above bucket {}",
                    i - 1
                );
            }
        }
    }

    #[test]
    fn quantiles_match_injected_latencies_within_one_bucket() {
        let mut counts = vec![0u64; LATENCY_BUCKETS];
        // 90 answers at 140 µs, 9 at 680 µs, 1 at 20 ms.
        for (us, n) in [(140u32, 90u64), (680, 9), (20_000, 1)] {
            counts[bucket(us)] += n;
        }
        let within = |got: u32, want: u32| bucket(got - 1).abs_diff(bucket(want)) <= 1;
        assert!(within(quantile(&counts, 0.50), 140));
        assert!(within(quantile(&counts, 0.99), 680));
        assert!(within(quantile(&counts, 1.0), 20_000));
        assert_eq!(quantile(&[0; 4], 0.5), 0);
    }
}
