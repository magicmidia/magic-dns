//! Response Rate Limiting for UDP (docs/12 §6): identical responses (client prefix, name, type, rcode)
//! above `responses_per_second` are dropped, every `slip`-th one goes out truncated (TC=1) so a real
//! client retries over TCP. Lock-free: a fixed table of atomic (second, count) slots indexed by hash
//! (collisions can only limit a little early, never let floods through).

use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::acl::CidrSet;

const SLOTS: usize = 1 << 16;

#[derive(Debug)]
pub struct Rrl {
    rate: u32,
    slip: u32,
    v4_prefix: u8,
    v6_prefix: u8,
    exempt: CidrSet,
    slots: Box<[AtomicU64]>,
    hasher: std::collections::hash_map::RandomState,
    pub dropped: AtomicU64,
    pub slipped: AtomicU64,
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
        IpAddr::V4(a) => u128::from(u32::from(a)) >> (32 - u32::from(v4.min(32))) << 1,
        IpAddr::V6(a) => (u128::from(a) >> (128 - u32::from(v6.min(128)))) << 1 | 1,
    }
}

impl Rrl {
    #[must_use]
    pub fn new(rate: u32, slip: u32, v4_prefix: u8, v6_prefix: u8, exempt: CidrSet) -> Self {
        Self {
            rate,
            slip,
            v4_prefix: v4_prefix.clamp(1, 32),
            v6_prefix: v6_prefix.clamp(1, 128),
            exempt,
            slots: (0..SLOTS).map(|_| AtomicU64::new(0)).collect(),
            hasher: std::collections::hash_map::RandomState::new(),
            dropped: AtomicU64::new(0),
            slipped: AtomicU64::new(0),
        }
    }

    /// Accounts one UDP `response` to `client` (no allocation, no lock).
    pub fn check(&self, client: IpAddr, response: &[u8]) -> Verdict {
        if self.rate == 0 || response.len() < 12 || self.exempt.contains(client) {
            return Verdict::Send;
        }
        let mut h = self.hasher.build_hasher();
        h.write_u128(mask(client, self.v4_prefix, self.v6_prefix));
        h.write_u8(response[3] & 0x0F); // rcode: NXDOMAIN floods are limited apart from answers
        // Question (name + type) as sent: same name/type ⇒ same key.
        let end = question_end(response).unwrap_or(12);
        for b in &response[12..end] {
            h.write_u8(b.to_ascii_lowercase());
        }
        let slot = &self.slots[usize::try_from(h.finish()).unwrap_or(0) % SLOTS];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            & 0xFFFF_FFFF;
        // Slot = second (high 32 bits) | count (low 32 bits). Compare-exchange: concurrent workers never
        // lose an increment (a load/store pair let floods through above the rate).
        let next = |previous: u64| {
            if previous >> 32 == now {
                (previous & 0xFFFF_FFFF).saturating_add(1).min(0xFFFF_FFFF) | now << 32
            } else {
                now << 32 | 1
            }
        };
        let mut previous = slot.load(Relaxed);
        let count = loop {
            let value = next(previous);
            match slot.compare_exchange_weak(previous, value, Relaxed, Relaxed) {
                Ok(_) => break value & 0xFFFF_FFFF,
                Err(current) => previous = current,
            }
        };
        if count <= u64::from(self.rate) {
            return Verdict::Send;
        }
        let over = count - u64::from(self.rate);
        if self.slip > 0 && over % u64::from(self.slip) == 0 {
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

    #[test]
    fn limits_identical_responses_and_slips() {
        let rrl = Rrl::new(
            2,
            2,
            24,
            56,
            CidrSet::parse_all(&["10.0.0.0/8"]).expect("cidr"),
        );
        let response = b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let client: IpAddr = "192.0.2.7".parse().expect("ip");
        let verdicts: Vec<Verdict> = (0..6).map(|_| rrl.check(client, response)).collect();
        assert_eq!(&verdicts[..2], [Verdict::Send, Verdict::Send]);
        assert!(
            verdicts[2..].contains(&Verdict::Truncate) && verdicts[2..].contains(&Verdict::Drop)
        );
        // Same /24 shares the budget; exempt networks never do.
        assert_ne!(
            rrl.check("192.0.2.200".parse().expect("ip"), response),
            Verdict::Send
        );
        assert_eq!(
            rrl.check("10.1.1.1".parse().expect("ip"), response),
            Verdict::Send
        );
        let mut buf = response.to_vec();
        let n = truncate(&mut buf, response.len());
        assert_eq!((n, buf[2] & 0x02, buf[7]), (19, 0x02, 0));
        // Unparsable question (compression pointer): header only, never the full response.
        let mut bad =
            b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01".to_vec();
        let len = bad.len();
        assert_eq!((truncate(&mut bad, len), bad[5], bad[7]), (12, 0, 0));
    }

    /// Concurrent workers cannot push a key above its rate (no lost increments).
    #[test]
    fn concurrent_updates_respect_the_rate() {
        let rrl = std::sync::Arc::new(Rrl::new(500, 0, 24, 56, CidrSet::new()));
        let response = b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let client: IpAddr = "192.0.2.7".parse().expect("ip");
        let second = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        };
        let start = second();
        let sent: usize = (0..8)
            .map(|_| {
                let rrl = rrl.clone();
                std::thread::spawn(move || {
                    (0..20_000)
                        .filter(|_| rrl.check(client, response) == Verdict::Send)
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
