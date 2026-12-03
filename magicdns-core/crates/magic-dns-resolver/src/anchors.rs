//! RFC 5011 automated updates of the root trust anchors (docs/16 A14). Each validated `DNSKEY .`
//! `RRset` is observed: a new SEP key becomes trusted only after it was seen for the add hold-down
//! (30 days); a key that disappears stays trusted (missing); a key published with the REVOKE bit
//! stops being trusted at once. The state is plain text so the daemon can keep it in LMDB `meta`.

use std::fmt::Write as _;

use base64::Engine as _;
use hickory_proto::dnssec::rdata::DNSKEY;
use hickory_proto::dnssec::{Algorithm, PublicKey, PublicKeyBuf};

/// RFC 5011 §2.4.1: a new key must be seen this long before it is trusted.
pub const HOLD_DOWN_SECS: u64 = 30 * 86_400;
const REVOKE: u16 = 0x0080;
/// Zone key + SEP flags (257).
const SEP_KSK: u16 = 0x0101;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Seen first at this Unix time, not trusted yet.
    AddPending(u64),
    Valid,
    /// Trusted, but absent from the last `RRset`.
    Missing,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Anchor {
    algorithm: Algorithm,
    key: Vec<u8>,
    state: State,
}

/// The tracked root keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorSet {
    anchors: Vec<Anchor>,
}

impl AnchorSet {
    /// Configured anchors, all trusted.
    #[must_use]
    pub fn from_keys(keys: &[DNSKEY]) -> Self {
        Self {
            anchors: keys
                .iter()
                .map(|k| Anchor {
                    algorithm: k.public_key().algorithm(),
                    key: k.public_key().public_bytes().to_vec(),
                    state: State::Valid,
                })
                .collect(),
        }
    }

    /// Keys to trust now (valid or missing), as SEP DNSKEYs.
    #[must_use]
    pub fn trusted(&self) -> Vec<DNSKEY> {
        self.anchors
            .iter()
            .filter(|a| matches!(a.state, State::Valid | State::Missing))
            .map(|a| DNSKEY::with_flags(SEP_KSK, PublicKeyBuf::new(a.key.clone(), a.algorithm)))
            .collect()
    }

    /// Applies one validated `DNSKEY .` `RRset` seen at `now` (Unix seconds); `true` = changed.
    /// shortcut: a REVOKE-flagged key is trusted to be revoked because the `RRset` was validated by
    /// a trusted key (RFC 5011 also wants the revoked key's self-signature); add it if keys rotate
    /// without a second trusted key.
    pub fn observe(&mut self, rrset: &[DNSKEY], now: u64) -> bool {
        let before = self.clone();
        let present = |a: &Anchor| {
            rrset.iter().find(|k| {
                k.public_key().algorithm() == a.algorithm && k.public_key().public_bytes() == a.key
            })
        };
        self.anchors.retain_mut(|a| {
            let seen = present(a);
            a.state = match (a.state, seen) {
                (State::Revoked | State::AddPending(_), None) => return false,
                (_, Some(k)) if k.flags() & REVOKE != 0 => State::Revoked,
                (State::Valid | State::Missing, None) => State::Missing,
                (State::Valid | State::Missing, Some(_)) => State::Valid,
                (State::AddPending(at), Some(_)) if now.saturating_sub(at) >= HOLD_DOWN_SECS => {
                    State::Valid
                }
                (state, Some(_)) => state,
            };
            true
        });
        for k in rrset {
            let new = k.zone_key()
                && k.secure_entry_point()
                && !k.revoke()
                && !self.anchors.iter().any(|a| {
                    a.algorithm == k.public_key().algorithm()
                        && a.key == k.public_key().public_bytes()
                });
            if new {
                self.anchors.push(Anchor {
                    algorithm: k.public_key().algorithm(),
                    key: k.public_key().public_bytes().to_vec(),
                    state: State::AddPending(now),
                });
            }
        }
        *self != before
    }

    /// One line per key: `<state> <since> <algorithm> <base64 key>`.
    #[must_use]
    pub fn encode(&self) -> String {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut out = String::new();
        for a in &self.anchors {
            let (state, since) = match a.state {
                State::AddPending(at) => ("pending", at),
                State::Valid => ("valid", 0),
                State::Missing => ("missing", 0),
                State::Revoked => ("revoked", 0),
            };
            let alg = u8::from(a.algorithm);
            let _ = writeln!(out, "{state} {since} {alg} {}", b64.encode(&a.key));
        }
        out
    }

    /// Parses [`Self::encode`]; `None` when any line is malformed or nothing would be trusted.
    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let anchors = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let mut f = line.split_whitespace();
                let (state, since) = (f.next()?, f.next()?.parse().ok()?);
                let algorithm = Algorithm::from_u8(f.next()?.parse().ok()?);
                let key = b64.decode(f.next()?).ok()?;
                let state = match state {
                    "pending" => State::AddPending(since),
                    "valid" => State::Valid,
                    "missing" => State::Missing,
                    "revoked" => State::Revoked,
                    _ => return None,
                };
                Some(Anchor {
                    algorithm,
                    key,
                    state,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let set = Self { anchors };
        (!set.trusted().is_empty()).then_some(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8, flags: u16) -> DNSKEY {
        DNSKEY::with_flags(flags, PublicKeyBuf::new(vec![byte; 32], Algorithm::ED25519))
    }

    /// Simulated clock: a new KSK is trusted only after 30 days; the old one is revoked.
    #[test]
    fn rollover_with_hold_down_and_revocation() {
        let (k1, k2) = (key(1, 257), key(2, 257));
        let mut set = AnchorSet::from_keys(std::slice::from_ref(&k1));
        let t0 = 1_800_000_000;
        assert!(set.observe(&[k1.clone(), k2.clone()], t0));
        assert_eq!(set.trusted().len(), 1, "k2 waits for the hold-down");
        assert!(!set.observe(&[k1.clone(), k2.clone()], t0 + HOLD_DOWN_SECS - 1));
        assert_eq!(set.trusted().len(), 1);
        assert!(set.observe(&[k1.clone(), k2.clone()], t0 + HOLD_DOWN_SECS));
        assert_eq!(set.trusted().len(), 2, "k2 trusted after 30 days");
        assert!(set.observe(
            &[key(1, SEP_KSK | REVOKE), k2.clone()],
            t0 + HOLD_DOWN_SECS + 1
        ));
        assert_eq!(set.trusted(), vec![k2.clone()], "k1 revoked");
        let restored = AnchorSet::decode(&set.encode()).expect("decode");
        assert_eq!(restored, set);
        // A pending key that disappears starts over; a trusted one that disappears stays trusted.
        let k3 = key(3, 257);
        set.observe(&[k2.clone(), k3.clone()], t0);
        set.observe(&[], t0 + 1);
        assert_eq!(set.trusted(), vec![k2]);
        assert!(set.encode().lines().all(|l| !l.starts_with("pending")));
    }
}
