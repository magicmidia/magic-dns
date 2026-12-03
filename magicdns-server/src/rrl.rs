//! Response Rate Limiting for UDP (docs/12 §6, docs/16 A13): identical responses (client prefix,
//! name, type, rcode) share a token bucket credited `responses_per_second` per second (error responses
//! — NXDOMAIN, SERVFAIL, REFUSED — `errors_per_second`, 0 = the same rate). A key over its rate goes
//! into debt down to `window_secs` seconds of credit, so a flood must stop for a while before answers
//! flow again (BIND's window). Limited responses are dropped, every `slip`-th one goes out truncated
//! (TC=1) so a real client retries over TCP; `log_only` only counts them.
//!
//! Lock-free: a fixed table of atomic (second, balance) slots indexed by hash (collisions can only
//! limit a little early, never let floods through).

use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::acl::CidrSet;
use crate::stats::STATS;

const SLOTS: usize = 1 << 16;

/// RRL settings in force (from the node runtime, see `tuning`).
#[derive(Debug, Clone, Default)]
pub struct Params {
    pub enabled: bool,
    pub rate: u32,
    /// 0 = `rate`.
    pub errors_rate: u32,
    pub window_secs: u32,
    pub slip: u32,
    pub v4_prefix: u8,
    pub v6_prefix: u8,
    pub exempt: CidrSet,
    pub log_only: bool,
}

#[derive(Debug)]
pub struct Rrl {
    slots: Box<[AtomicU64]>,
    hasher: std::collections::hash_map::RandomState,
    pub dropped: AtomicU64,
    pub slipped: AtomicU64,
    limited: AtomicU64,
}

/// What to do with a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Send,
    Drop,
    /// Send only header + question with TC=1.
    Truncate,
}

fn mask(ip: IpAddr, v4: u8, v6: u8) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(a) => u128::from(u32::from(a)) >> (32 - u32::from(v4.clamp(1, 32))) << 1,
        IpAddr::V6(a) => (u128::from(a) >> (128 - u32::from(v6.clamp(1, 128)))) << 1 | 1,
    }
}

impl Default for Rrl {
    fn default() -> Self {
        Self::new()
    }
}

impl Rrl {
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: (0..SLOTS).map(|_| AtomicU64::new(0)).collect(),
            hasher: std::collections::hash_map::RandomState::new(),
            dropped: AtomicU64::new(0),
            slipped: AtomicU64::new(0),
            limited: AtomicU64::new(0),
        }
    }

    /// Accounts one UDP `response` to `client` (no allocation, no lock).
    pub fn check(&self, p: &Params, client: IpAddr, response: &[u8]) -> Verdict {
        if !p.enabled || response.len() < 12 || p.exempt.contains(client) {
            return Verdict::Send;
        }
        let rcode = response[3] & 0x0F;
        let rate = match rcode {
            2 | 3 | 5 if p.errors_rate > 0 => p.errors_rate,
            _ => p.rate,
        };
        if rate == 0 {
            return Verdict::Send;
        }
        let mut h = self.hasher.build_hasher();
        h.write_u128(mask(client, p.v4_prefix, p.v6_prefix));
        h.write_u8(rcode); // NXDOMAIN floods are limited apart from answers
        // Question (name + type) as sent: same name/type ⇒ same key.
        let end = question_end(response).unwrap_or(12);
        for b in &response[12..end] {
            h.write_u8(b.to_ascii_lowercase());
        }
        let slot = &self.slots[usize::try_from(h.finish()).unwrap_or(0) % SLOTS];
        let now = u32::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                & 0xFFFF_FFFF,
        )
        .unwrap_or(0);
        let rate = i64::from(rate);
        let floor = -(rate * i64::from(p.window_secs.max(1))).min(i64::from(i32::MAX));
        // Slot = second (high 32 bits) | balance (low 32 bits, i32). Compare-exchange: concurrent
        // workers never lose a debit.
        let next = |previous: u64| -> (u64, i64) {
            let second = u32::try_from(previous >> 32).unwrap_or(0);
            let low = u32::try_from(previous & 0xFFFF_FFFF).unwrap_or(0);
            let stored = i64::from(i32::from_ne_bytes(low.to_ne_bytes()));
            let balance = if previous == 0 {
                rate
            } else {
                (stored + i64::from(now.saturating_sub(second)) * rate).min(rate)
            };
            let balance = (balance - 1).max(floor);
            let bits = u32::from_ne_bytes(i32::try_from(balance).unwrap_or(i32::MIN).to_ne_bytes());
            (u64::from(now) << 32 | u64::from(bits), balance)
        };
        let mut previous = slot.load(Relaxed);
        let balance = loop {
            let (value, balance) = next(previous);
            match slot.compare_exchange_weak(previous, value, Relaxed, Relaxed) {
                Ok(_) => break balance,
                Err(current) => previous = current,
            }
        };
        if balance >= 0 {
            return Verdict::Send;
        }
        STATS.rrl_limit();
        if p.log_only {
            return Verdict::Send;
        }
        let n = self.limited.fetch_add(1, Relaxed) + 1;
        if p.slip > 0 && n % u64::from(p.slip) == 0 {
            self.slipped.fetch_add(1, Relaxed);
            Verdict::Truncate
        } else {
            self.dropped.fetch_add(1, Relaxed);
            Verdict::Drop
        }
    }
}

/// End of the question section (name + type + class) of a message.
#[must_use]
pub fn question_end(msg: &[u8]) -> Option<usize> {
    let mut pos = 12;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
        if len == 0 {
            return (msg.len() >= pos + 4).then_some(pos + 4);
        }
    }
}

/// Turns a response in place into header + question with TC=1; returns the new length. A question that
/// cannot be parsed is dropped too (header only): a slip must never carry the full response.
#[must_use]
pub fn truncate(buf: &mut [u8], len: usize) -> usize {
    if len < 12 {
        return 0;
    }
    buf[2] |= 0x02;
    buf[6..12].fill(0);
    question_end(&buf[..len]).unwrap_or_else(|| {
        buf[4..6].fill(0);
        12
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(rate: u32, slip: u32) -> Params {
        Params {
            enabled: true,
            rate,
            window_secs: 15,
            slip,
            v4_prefix: 24,
            v6_prefix: 56,
            exempt: CidrSet::parse_all(&["10.0.0.0/8"]).expect("cidr"),
            ..Params::default()
        }
    }

    const ANSWER: &[u8; 19] =
        b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";

    #[test]
    fn limits_identical_responses_and_slips() {
        let rrl = Rrl::new();
        let p = params(2, 2);
        let client: IpAddr = "192.0.2.7".parse().expect("ip");
        let verdicts: Vec<Verdict> = (0..6).map(|_| rrl.check(&p, client, ANSWER)).collect();
        assert_eq!(&verdicts[..2], [Verdict::Send, Verdict::Send]);
        assert!(
            verdicts[2..].contains(&Verdict::Truncate) && verdicts[2..].contains(&Verdict::Drop)
        );
        // Same /24 shares the budget; exempt networks never do.
        assert_ne!(
            rrl.check(&p, "192.0.2.200".parse().expect("ip"), ANSWER),
            Verdict::Send
        );
        assert_eq!(
            rrl.check(&p, "10.1.1.1".parse().expect("ip"), ANSWER),
            Verdict::Send
        );
        let mut buf = ANSWER.to_vec();
        let n = truncate(&mut buf, ANSWER.len());
        assert_eq!((n, buf[2] & 0x02, buf[7]), (19, 0x02, 0));
        // Unparsable question (compression pointer): header only, never the full response.
        let mut bad =
            b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01".to_vec();
        let len = bad.len();
        assert_eq!((truncate(&mut bad, len), bad[5], bad[7]), (12, 0, 0));
    }

    /// Error responses use their own rate; `log_only` counts without limiting.
    #[test]
    fn errors_bucket_and_log_only() {
        let rrl = Rrl::new();
        let mut p = Params {
            errors_rate: 1,
            ..params(100, 0)
        };
        let client: IpAddr = "198.51.100.1".parse().expect("ip");
        let mut nxdomain = ANSWER.to_vec();
        nxdomain[3] = 0x83;
        assert_eq!(rrl.check(&p, client, &nxdomain), Verdict::Send);
        assert_eq!(rrl.check(&p, client, &nxdomain), Verdict::Drop, "1 error/s");
        assert_eq!(
            rrl.check(&p, client, ANSWER),
            Verdict::Send,
            "answers: 100/s"
        );
        p.log_only = true;
        let before = STATS.snapshot().rrl_limited;
        assert_eq!(rrl.check(&p, client, &nxdomain), Verdict::Send);
        assert!(STATS.snapshot().rrl_limited > before);
        p.enabled = false;
        assert_eq!(rrl.check(&p, client, &nxdomain), Verdict::Send);
    }

    /// Concurrent workers cannot push a key above its rate (no lost debits).
    #[test]
    fn concurrent_updates_respect_the_rate() {
        let rrl = std::sync::Arc::new(Rrl::new());
        let p = std::sync::Arc::new(params(500, 0));
        let client: IpAddr = "192.0.2.7".parse().expect("ip");
        let second = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        };
        let start = second();
        let sent: usize = (0..8)
            .map(|_| {
                let (rrl, p) = (rrl.clone(), p.clone());
                std::thread::spawn(move || {
                    (0..20_000)
                        .filter(|_| rrl.check(&p, client, ANSWER) == Verdict::Send)
                        .count()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().expect("thread"))
            .sum();
        let seconds = usize::try_from(second() - start + 1).expect("secs");
        assert!(sent <= 500 * seconds, "{sent} sent in {seconds}s");
    }
}
