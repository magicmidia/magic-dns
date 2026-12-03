//! DNSSEC validation in the recursive slow path (RFC 4033–4035, RFC 5155, docs/12 §3).
//!
//! Bottom-up chain of trust: the RRSIG signer of each `RRset` names the zone whose keys must be
//! trusted; a zone's DNSKEY `RRset` is trusted through the DS `RRset` its parent signed, up to the root
//! trust anchors. The trust of each zone (keys, or proven unsigned) is memoized in
//! `Resolver::trust_cache`, so a hot domain does not re-walk the chain. Crypto is hickory-proto's.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm, TrustAnchors, Verifier};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use magic_dns_core::resolve::Upstream;

use crate::{MAX_CNAME_CHAIN, QUERY_BUDGET, ResolveError, Resolver, name_from_wire};

/// Validated NSEC records kept per zone (RFC 8198); the oldest go first.
const MAX_ZONE_NSECS: usize = 512;

/// One validated NSEC (with its RRSIGs) usable until `expires`.
#[derive(Debug)]
struct Span {
    owner: Name,
    nsec: NSEC,
    records: Vec<Record>,
    expires: Instant,
}

/// The validated NSEC records of one signed zone and its latest SOA (with RRSIGs).
#[derive(Debug, Default)]
pub(crate) struct ZoneNsecs {
    soa: Vec<Record>,
    spans: Vec<Arc<Span>>,
}

/// RFC 9276 §3.2: past this many NSEC3 iterations the proof is treated as insecure.
const MAX_NSEC3_ITERATIONS: u16 = 150;

/// Validation state of a cached answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Validation {
    /// Not validated: the client did not ask (DO=0, AD=0), sent CD=1, or validation is off.
    #[default]
    Unchecked,
    /// Proven unsigned (no DS, unsupported algorithm, NSEC3 opt-out): answered without AD.
    Insecure,
    /// Chain of trust verified up to an anchor: answered with AD=1.
    Secure,
}

/// Keys that sign the data at a name, or proof that it lies in unsigned territory.
#[derive(Debug, Clone)]
pub(crate) enum Trust {
    Secure(Arc<[DNSKEY]>),
    Insecure,
}

/// Root KSKs built into hickory-proto (key tags 20326 and 38696), flags 257.
#[must_use]
pub fn root_anchors() -> Vec<DNSKEY> {
    let anchors = TrustAnchors::default();
    (0..anchors.len())
        .filter_map(|i| anchors.get(i))
        .map(|k| DNSKEY::with_flags(257, k.clone()))
        .collect()
}

/// Algorithms 8, 10, 13, 14 and 15 (docs/12 §3); anything else counts as unsigned (RFC 4035 §5.2).
fn supported(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RSASHA256
            | Algorithm::RSASHA512
            | Algorithm::ECDSAP256SHA256
            | Algorithm::ECDSAP384SHA384
            | Algorithm::ED25519
    )
}

/// Current time in RRSIG serial-number form (RFC 4034 §3.1.5: seconds modulo 2^32).
fn unix_now() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(secs & u64::from(u32::MAX)).unwrap_or(0)
}

/// Seconds left on `sig` if `inception <= now <= expiration` (serial arithmetic).
fn time_left(sig: &RRSIG, now: u32) -> Option<u32> {
    let input = sig.input();
    let since = now.wrapping_sub(input.sig_inception.get());
    let left = input.sig_expiration.get().wrapping_sub(now);
    (since < 1 << 31 && left < 1 << 31).then_some(left)
}

/// The type a record is about (an RRSIG: the type it covers).
fn about(r: &Record) -> RecordType {
    rrsig(r).map_or(r.record_type(), |s| s.input().type_covered)
}

fn rrsig(r: &Record) -> Option<&RRSIG> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s),
        _ => None,
    }
}

/// Real label count (hickory's `num_labels` does not count a leading `*`).
fn labels(n: &Name) -> usize {
    n.iter().count()
}

/// One `RRset` of a section with the RRSIGs covering it.
struct RrSet<'a> {
    owner: &'a Name,
    rtype: RecordType,
    records: Vec<&'a Record>,
    sigs: Vec<&'a RRSIG>,
}

fn rrsets(records: &[Record]) -> Vec<RrSet<'_>> {
    let mut sets: Vec<RrSet<'_>> = Vec::new();
    for r in records
        .iter()
        .filter(|r| r.record_type() != RecordType::RRSIG)
    {
        if let Some(s) = sets
            .iter_mut()
            .find(|s| s.rtype == r.record_type() && *s.owner == r.name)
        {
            s.records.push(r);
        } else {
            sets.push(RrSet {
                owner: &r.name,
                rtype: r.record_type(),
                records: vec![r],
                sigs: Vec::new(),
            });
        }
    }
    for r in records {
        if let Some(sig) = rrsig(r) {
            if let Some(s) = sets
                .iter_mut()
                .find(|s| s.rtype == sig.input().type_covered && *s.owner == r.name)
            {
                s.sigs.push(sig);
            }
        }
    }
    sets
}

/// Signature checks per `RRset`, keys per key tag, denial `RRset`s per proof and answer `RRset`s
/// per response that the validator is willing to try (`KeyTrap` / `NSEC3` floods).
const MAX_SIGS: usize = 4;
const MAX_SAME_TAG: usize = 2;
const MAX_DENIAL_SETS: usize = 8;
const MAX_ANSWER_SETS: usize = 16;

/// `set` is the CNAME a DNAME at `owner` → `target` synthesizes (RFC 6672 §2.2).
fn synthesized(set: &RrSet<'_>, owner: &Name, target: &Name) -> bool {
    if !owner.zone_of(set.owner) || set.owner == owner {
        return false;
    }
    let (from, to) = (
        owner.to_ascii().to_ascii_lowercase(),
        target.to_ascii().to_ascii_lowercase(),
    );
    let name = set.owner.to_ascii().to_ascii_lowercase();
    let Some(prefix) = name.strip_suffix(&from) else {
        return false;
    };
    let expected = if to == "." {
        prefix.to_owned()
    } else {
        format!("{prefix}{to}")
    };
    set.records.iter().all(|r| match &r.data {
        RData::CNAME(c) => c.0.to_ascii().eq_ignore_ascii_case(&expected),
        _ => false,
    })
}
/// Supported-algorithm signer of `set` that may sign it (an ancestor-or-self of the owner).
fn signer<'a>(set: &RrSet<'a>) -> Option<&'a Name> {
    set.sigs
        .iter()
        .filter(|s| supported(s.input().algorithm))
        .map(|s| &s.input().signer_name)
        .find(|z| z.zone_of(set.owner))
}

/// Verifies `set` with one of `keys`: (seconds until that RRSIG expires, its Labels field).
/// Bounded work (`KeyTrap`, CVE-2023-50387): at most [`MAX_SIGS`] RRSIGs per `RRset` and\n/// [`MAX_SAME_TAG`] keys per RRSIG are tried.
fn verify(set: &RrSet<'_>, keys: &[DNSKEY], now: u32) -> Option<(u32, u8)> {
    set.sigs
        .iter()
        .filter(|sig| supported(sig.input().algorithm))
        .take(MAX_SIGS)
        .find_map(|sig| {
            let input = sig.input();
            let left = time_left(sig, now)?;
            keys.iter()
                .filter(|k| {
                    k.zone_key()
                        && !k.revoke()
                        && k.algorithm() == input.algorithm
                        && k.calculate_key_tag().ok() == Some(input.key_tag)
                })
                .take(MAX_SAME_TAG)
                .any(|k| {
                    k.verify_rrsig(set.owner, DNSClass::IN, sig, set.records.iter().copied())
                        .is_ok()
                })
                .then_some((left, input.num_labels))
        })
}

/// The DNSKEY `RRset` of `zone` in `m`, trusted if a key accepted by `entry` signs it.
fn zone_keys(
    zone: &Name,
    m: &Message,
    entry: impl Fn(&DNSKEY) -> bool,
    now: u32,
) -> Result<Trust, ResolveError> {
    let sets = rrsets(&m.answers);
    let set = sets
        .iter()
        .find(|s| s.rtype == RecordType::DNSKEY && s.owner == zone)
        .ok_or(ResolveError::Bogus("no DNSKEY RRset"))?;
    let keys: Vec<DNSKEY> = set
        .records
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
            _ => None,
        })
        .collect();
    let trusted: Vec<DNSKEY> = keys.iter().filter(|k| entry(k)).cloned().collect();
    if trusted.is_empty() {
        return Err(ResolveError::Bogus(
            "no DNSKEY matches the DS or trust anchor",
        ));
    }
    verify(set, &trusted, now).ok_or(ResolveError::Bogus(
        "DNSKEY RRset not signed by a trusted key",
    ))?;
    Ok(Trust::Secure(keys.into()))
}

type Owned<'a, T> = Vec<(&'a Name, &'a T)>;

/// NSEC and NSEC3 `RRset`s of `section` owned by `zone` whose signatures verify with `keys`.
fn denials<'a>(
    section: &'a [Record],
    zone: &Name,
    keys: &[DNSKEY],
    now: u32,
) -> (Owned<'a, NSEC>, Owned<'a, NSEC3>) {
    let (mut nsecs, mut hashed) = (Vec::new(), Vec::new());
    // A proof needs at most 3 records; extra ones only cost signature checks.
    let candidates = rrsets(section)
        .into_iter()
        .filter(|s| zone.zone_of(s.owner) && signer(s) == Some(zone))
        .take(MAX_DENIAL_SETS);
    for set in candidates {
        if verify(&set, keys, now).is_none() {
            continue;
        }
        for r in &set.records {
            match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC(n)) => nsecs.push((&r.name, n)),
                RData::DNSSEC(DNSSECRData::NSEC3(n)) => hashed.push((&r.name, n)),
                _ => {}
            }
        }
    }
    (nsecs, hashed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denial {
    Proven,
    /// Covered by an NSEC3 opt-out span (or too many iterations): insecure, never bogus.
    OptOut,
}

/// `owner < name < next` in canonical order, wrapping at the end of the chain (RFC 4034 §6.1).
fn covers(owner: &Name, next: &Name, name: &Name) -> bool {
    owner < name && (name < next || next <= owner)
}

/// Longest common ancestor of `a` and `b`.
fn common(a: &Name, b: &Name) -> Name {
    let n = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
        .count();
    a.trim_to(n)
}

fn lacks(types: &hickory_proto::rr::RecordTypeSet, qtype: RecordType) -> bool {
    !types.contains(qtype) && !types.contains(RecordType::CNAME)
}

/// NSEC covering `name` that may prove it absent (RFC 6840 §4.1: not a parent-side cut above it).
fn nsec_cover<'a>(nsecs: &[(&'a Name, &'a NSEC)], name: &Name) -> Option<(&'a Name, &'a NSEC)> {
    nsecs.iter().copied().find(|(o, n)| {
        covers(o, n.next_domain_name(), name) && !(n.is_ancestor_delegation() && o.zone_of(name))
    })
}

/// NXDOMAIN / NODATA proof with NSEC (RFC 4035 §5.4).
fn nsec_proof(
    qname: &Name,
    qtype: RecordType,
    nx: bool,
    nsecs: &[(&Name, &NSEC)],
) -> Option<Denial> {
    let cover = nsec_cover(nsecs, qname);
    if !nx {
        if let Some((_, n)) = nsecs.iter().find(|(o, _)| *o == qname) {
            let ok = lacks(n.type_set(), qtype)
                && (qtype == RecordType::DS || !n.is_ancestor_delegation());
            return ok.then_some(Denial::Proven);
        }
        // Empty non-terminal: the next name lies below qname.
        if cover.is_some_and(|(_, n)| qname.zone_of(n.next_domain_name())) {
            return Some(Denial::Proven);
        }
    }
    let (owner, n) = cover?;
    let (a, b) = (common(qname, owner), common(qname, n.next_domain_name()));
    let encloser = if labels(&a) >= labels(&b) { a } else { b };
    let wild = encloser.prepend_label("*").ok()?;
    let proven = if nx {
        nsec_cover(nsecs, &wild).is_some()
    } else {
        // Wildcard NODATA (RFC 4035 §3.1.3.4).
        nsecs
            .iter()
            .any(|(o, n)| **o == wild && lacks(n.type_set(), qtype))
    };
    proven.then_some(Denial::Proven)
}

/// RFC 4648 §7 base32hex (the NSEC3 owner label), case-insensitive, unpadded.
fn base32hex(label: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(label.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in label.iter().map(u8::to_ascii_lowercase) {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            _ => return None,
        };
        acc = ((acc << 5) | u32::from(v)) & 0xFFFF; // at most 12 pending bits
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

/// The NSEC3 chain of one zone with one parameter set.
struct Nsec3Chain<'a> {
    salt: &'a [u8],
    iterations: u16,
    links: Vec<(Vec<u8>, &'a NSEC3)>,
}

impl<'a> Nsec3Chain<'a> {
    fn new(zone: &Name, hashed: &[(&'a Name, &'a NSEC3)]) -> Option<Self> {
        let first = hashed.first()?.1;
        let (salt, iterations) = (first.salt(), first.iterations());
        let links = hashed
            .iter()
            .filter(|(o, n)| {
                n.salt() == salt && n.iterations() == iterations && o.base_name() == *zone
            })
            .filter_map(|(o, n)| Some((base32hex(o.iter().next()?)?, *n)))
            .collect();
        Some(Self {
            salt,
            iterations,
            links,
        })
    }

    fn hash(&self, name: &Name) -> Option<Vec<u8>> {
        Nsec3HashAlgorithm::SHA1
            .hash(self.salt, name, self.iterations)
            .ok()
            .map(|d| d.as_ref().to_vec())
    }

    fn matching(&self, name: &Name) -> Option<&'a NSEC3> {
        let h = self.hash(name)?;
        self.links.iter().find(|(o, _)| *o == h).map(|(_, n)| *n)
    }

    fn covering(&self, name: &Name) -> Option<&'a NSEC3> {
        let h = self.hash(name)?;
        self.links
            .iter()
            .find(|(o, n)| {
                let next = n.next_hashed_owner_name();
                o.as_slice() < h.as_slice() && (h.as_slice() < next || next <= o.as_slice())
            })
            .map(|(_, n)| *n)
    }

    /// NXDOMAIN / NODATA proof (RFC 5155 §8.4–8.7). Opt-out spans give insecure answers: the
    /// name may sit under an unsigned delegation (§9.2).
    fn proof(&self, qname: &Name, qtype: RecordType, nx: bool, zone: &Name) -> Option<Denial> {
        if self.iterations > MAX_NSEC3_ITERATIONS {
            return Some(Denial::OptOut);
        }
        if !nx {
            if let Some(n) = self.matching(qname) {
                let ok = lacks(n.type_set(), qtype)
                    && (qtype == RecordType::DS || !n.is_ancestor_delegation());
                return ok.then_some(Denial::Proven);
            }
        }
        // Closest encloser proof (§8.3): the deepest existing ancestor, and its next closer
        // name covered.
        let mut found = None;
        for n in (labels(zone)..labels(qname)).rev() {
            let encloser = qname.trim_to(n);
            if let Some(m) = self.matching(&encloser) {
                if m.is_ancestor_delegation() {
                    return None;
                }
                found = Some((encloser, self.covering(&qname.trim_to(n + 1))?));
                break;
            }
        }
        let (encloser, next_closer) = found?;
        if next_closer.opt_out() {
            return Some(Denial::OptOut);
        }
        let wild = encloser.prepend_label("*").ok()?;
        let proven = if nx {
            self.covering(&wild).is_some()
        } else {
            qtype != RecordType::DS
                && self
                    .matching(&wild)
                    .is_some_and(|n| lacks(n.type_set(), qtype))
        };
        proven.then_some(Denial::Proven)
    }
}

/// What the parent proves about the absence of a DS at `zone`.
enum Absence {
    /// `zone` is not a delegation (no such name, or no NS there): it belongs to the parent zone.
    NotACut,
    /// A delegation without DS (or inside an opt-out span): unsigned below.
    Unsigned,
}

fn ds_absence(
    zone: &Name,
    parent: &Name,
    nsecs: &[(&Name, &NSEC)],
    hashed: &[(&Name, &NSEC3)],
) -> Option<Absence> {
    let by_types = |t: &hickory_proto::rr::RecordTypeSet| {
        if t.contains(RecordType::DS) {
            None
        } else if t.contains(RecordType::NS) && !t.contains(RecordType::SOA) {
            Some(Absence::Unsigned)
        } else {
            Some(Absence::NotACut)
        }
    };
    if !nsecs.is_empty() {
        if let Some((_, n)) = nsecs.iter().find(|(o, _)| *o == zone) {
            return by_types(n.type_set());
        }
        return nsec_cover(nsecs, zone).map(|_| Absence::NotACut);
    }
    let chain = Nsec3Chain::new(parent, hashed)?;
    if chain.iterations > MAX_NSEC3_ITERATIONS {
        return Some(Absence::Unsigned);
    }
    if let Some(n) = chain.matching(zone) {
        return by_types(n.type_set());
    }
    // Any ancestor-or-self of `zone` below the parent proven absent: no cut at `zone`.
    (labels(parent) + 1..=labels(zone)).rev().find_map(|n| {
        chain.covering(&zone.trim_to(n)).map(|c| {
            if c.opt_out() {
                Absence::Unsigned
            } else {
                Absence::NotACut
            }
        })
    })
}

fn min_cap(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    a.zip(b).map(|(a, b)| a.min(b))
}

impl Resolver {
    /// Validates the answer `m` to `qname`/`qtype`. `Ok(Some(seconds))` = secure (the TTL must not
    /// outlive the earliest RRSIG expiry), `Ok(None)` = insecure, `Err(Bogus)` = bogus.
    pub(crate) async fn validate(
        &self,
        qname: &Name,
        qtype: RecordType,
        m: &Message,
        upstream: &Upstream,
    ) -> Result<Option<u32>, ResolveError> {
        let now = unix_now();
        let mut budget = QUERY_BUDGET;
        let mut cap = Some(u32::MAX);
        let sets = rrsets(&m.answers);
        if sets.len() > MAX_ANSWER_SETS {
            return Err(ResolveError::Bogus("too many RRsets to validate"));
        }
        let dnames: Vec<(&Name, Name)> = sets
            .iter()
            .filter(|s| s.rtype == RecordType::DNAME)
            // hickory keeps DNAME as unknown RDATA: an uncompressed name (RFC 6672 §2.1).
            .filter_map(|s| {
                let raw = s.records.first()?.data.to_bytes().ok()?;
                Some((s.owner, name_from_wire(&raw).ok()?))
            })
            .collect();
        for set in &sets {
            // RFC 6672 §5.3.1: the CNAME synthesized from a DNAME is unsigned; the DNAME is proof,
            // but only for the exact substitution (§2.2) — any other target must be signed.
            if set.rtype == RecordType::CNAME
                && set.sigs.is_empty()
                && dnames
                    .iter()
                    .any(|(owner, target)| synthesized(set, owner, target))
            {
                continue;
            }
            let r = self
                .check_rrset(set, &m.authorities, upstream, &mut budget, now)
                .await?;
            cap = min_cap(cap, r);
        }
        let mut target = qname.clone();
        if qtype != RecordType::CNAME {
            for _ in 0..MAX_CNAME_CHAIN {
                let next = sets
                    .iter()
                    .find(|s| s.rtype == RecordType::CNAME && *s.owner == target)
                    .and_then(|s| match &s.records.first()?.data {
                        RData::CNAME(c) => Some(c.0.clone()),
                        _ => None,
                    });
                match next {
                    Some(n) => target = n,
                    None => break,
                }
            }
        }
        let answered = sets.iter().any(|s| *s.owner == target && s.rtype == qtype);
        if !answered {
            let r = self
                .check_denial(&target, qtype, m, upstream, &mut budget, now)
                .await?;
            cap = min_cap(cap, r);
        }
        Ok(cap)
    }

    async fn check_rrset(
        &self,
        set: &RrSet<'_>,
        authority: &[Record],
        upstream: &Upstream,
        budget: &mut u32,
        now: u32,
    ) -> Result<Option<u32>, ResolveError> {
        let Some(zone) = signer(set) else {
            return match self.trust(set.owner, upstream, budget).await? {
                Trust::Insecure => Ok(None),
                Trust::Secure(_) => Err(ResolveError::Bogus("missing RRSIG")),
            };
        };
        let keys = match self.trust(zone, upstream, budget).await? {
            Trust::Insecure => return Ok(None),
            Trust::Secure(keys) => keys,
        };
        let (left, sig_labels) =
            verify(set, &keys, now).ok_or(ResolveError::Bogus("invalid or expired RRSIG"))?;
        if usize::from(sig_labels) < labels(set.owner) {
            // RFC 4035 §5.3.4: a wildcard expansion needs proof that the owner itself is absent.
            let (nsecs, hashed) = denials(authority, zone, &keys, now);
            let proof = if nsecs.is_empty() {
                Nsec3Chain::new(zone, &hashed).and_then(|c| {
                    let next_closer = set.owner.trim_to(usize::from(sig_labels) + 1);
                    c.covering(&next_closer).map(|n| {
                        if n.opt_out() {
                            Denial::OptOut
                        } else {
                            Denial::Proven
                        }
                    })
                })
            } else {
                nsec_cover(&nsecs, set.owner).map(|_| Denial::Proven)
            };
            match proof {
                Some(Denial::Proven) => {}
                Some(Denial::OptOut) => return Ok(None),
                None => return Err(ResolveError::Bogus("wildcard answer without denial proof")),
            }
        }
        Ok(Some(left))
    }

    async fn check_denial(
        &self,
        name: &Name,
        qtype: RecordType,
        m: &Message,
        upstream: &Upstream,
        budget: &mut u32,
        now: u32,
    ) -> Result<Option<u32>, ResolveError> {
        let zone = m
            .authorities
            .iter()
            .filter_map(rrsig)
            .filter(|s| {
                supported(s.input().algorithm)
                    && matches!(
                        s.input().type_covered,
                        RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
                    )
            })
            .map(|s| &s.input().signer_name)
            .find(|z| z.zone_of(name));
        let Some(zone) = zone else {
            return match self.trust(name, upstream, budget).await? {
                Trust::Insecure => Ok(None),
                Trust::Secure(_) => Err(ResolveError::Bogus("unsigned negative answer")),
            };
        };
        let keys = match self.trust(zone, upstream, budget).await? {
            Trust::Insecure => return Ok(None),
            Trust::Secure(keys) => keys,
        };
        let mut left = u32::MAX;
        for set in rrsets(&m.authorities)
            .iter()
            .filter(|s| s.rtype == RecordType::SOA)
        {
            let (l, _) = verify(set, &keys, now).ok_or(ResolveError::Bogus("invalid SOA RRSIG"))?;
            left = left.min(l);
        }
        let (nsecs, hashed) = denials(&m.authorities, zone, &keys, now);
        let nx = m.metadata.response_code == ResponseCode::NXDomain;
        let proof = if nsecs.is_empty() {
            Nsec3Chain::new(zone, &hashed).and_then(|c| c.proof(name, qtype, nx, zone))
        } else {
            nsec_proof(name, qtype, nx, &nsecs)
        };
        match proof {
            Some(Denial::Proven) => {
                if !nsecs.is_empty() && self.policy.load().policy.aggressive_nsec {
                    self.remember_nsecs(zone, &nsecs, &m.authorities);
                }
                Ok(Some(left))
            }
            Some(Denial::OptOut) => Ok(None),
            None => Err(ResolveError::Bogus("missing NSEC/NSEC3 denial proof")),
        }
    }

    /// Keeps the validated `nsecs` of `zone` (RFC 8198 §5.4: usable for min(NSEC TTL, SOA MINIMUM)).
    fn remember_nsecs(&self, zone: &Name, nsecs: &[(&Name, &NSEC)], authority: &[Record]) {
        let soa: Vec<Record> = authority
            .iter()
            .filter(|r| about(r) == RecordType::SOA && r.name == *zone)
            .cloned()
            .collect();
        let Some(minimum) = soa.iter().find_map(|r| match &r.data {
            RData::SOA(s) => Some(r.ttl.min(s.minimum)),
            _ => None,
        }) else {
            return;
        };
        let key = zone.to_lowercase().to_ascii();
        let at = Instant::now();
        let old = self.nsec_cache.get(&key).unwrap_or_default();
        let fresh: Vec<Arc<Span>> = nsecs
            .iter()
            .map(|(owner, nsec)| {
                let records: Vec<Record> = authority
                    .iter()
                    .filter(|r| r.name == **owner && about(r) == RecordType::NSEC)
                    .cloned()
                    .collect();
                let ttl = records
                    .iter()
                    .map(|r| r.ttl)
                    .min()
                    .unwrap_or(0)
                    .min(minimum);
                Arc::new(Span {
                    owner: (*owner).clone(),
                    nsec: (*nsec).clone(),
                    records,
                    expires: at + Duration::from_secs(u64::from(ttl)),
                })
            })
            .collect();
        let mut spans: Vec<Arc<Span>> = old
            .spans
            .iter()
            .filter(|s| s.expires > at && !fresh.iter().any(|f| f.owner == s.owner))
            .cloned()
            .collect();
        spans.extend(fresh);
        let excess = spans.len().saturating_sub(MAX_ZONE_NSECS);
        spans.drain(..excess);
        self.nsec_cache
            .insert(key, Arc::new(ZoneNsecs { soa, spans }));
    }

    /// RFC 8198 §5.1: the NXDOMAIN or NODATA answer for `name` that cached, validated NSEC records of
    /// its closest signed zone prove, with their RRSIGs and the zone SOA (TTLs counted down).
    pub(crate) fn synthesize_denial(&self, name: &Name, qtype: RecordType) -> Option<Message> {
        let (zone, nsecs) = (0..=labels(name)).rev().find_map(|n| {
            let zone = name.trim_to(n);
            let nsecs = self.nsec_cache.get(&zone.to_lowercase().to_ascii())?;
            Some((zone, nsecs))
        })?;
        let at = Instant::now();
        let live: Vec<&Arc<Span>> = nsecs.spans.iter().filter(|s| s.expires > at).collect();
        let pairs: Vec<(&Name, &NSEC)> = live.iter().map(|s| (&s.owner, &s.nsec)).collect();
        let nx = if nsec_proof(name, qtype, false, &pairs) == Some(Denial::Proven) {
            false
        } else if nsec_proof(name, qtype, true, &pairs) == Some(Denial::Proven) {
            true
        } else {
            return None;
        };
        // The proof: the NSEC at or covering `name`, and the ones about wildcards of its ancestors.
        let wilds: Vec<Name> = (labels(&zone)..labels(name))
            .filter_map(|n| name.trim_to(n).prepend_label("*").ok())
            .collect();
        let used: Vec<&Arc<Span>> = live
            .into_iter()
            .filter(|s| {
                let hits =
                    |x: &Name| s.owner == *x || covers(&s.owner, s.nsec.next_domain_name(), x);
                hits(name) || wilds.iter().any(hits)
            })
            .collect();
        let left = |expires: Instant| {
            u32::try_from(expires.saturating_duration_since(at).as_secs()).unwrap_or(u32::MAX)
        };
        let ttl = used.iter().map(|s| left(s.expires)).min()?;
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.metadata.response_code = if nx {
            ResponseCode::NXDomain
        } else {
            ResponseCode::NoError
        };
        m.add_query(Query::query(name.clone(), qtype));
        let records = nsecs
            .soa
            .iter()
            .chain(used.iter().flat_map(|s| s.records.iter()));
        m.authorities = records
            .map(|r| {
                let mut r = r.clone();
                r.ttl = r.ttl.min(ttl);
                r
            })
            .collect();
        Some(m)
    }

    /// Trust for the data at `zone` (memoized). For Forward/Stub upstreams a chain that cannot be
    /// fetched counts as insecure (docs/12 §3); for recursion it is an error.
    async fn trust(
        &self,
        zone: &Name,
        upstream: &Upstream,
        budget: &mut u32,
    ) -> Result<Trust, ResolveError> {
        let key = zone.to_lowercase().to_ascii();
        if let Some(t) = self.trust_cache.get(&key) {
            return Ok(t);
        }
        // Below an unsigned zone everything is unsigned: skip a DS query per new name.
        for n in (0..labels(zone)).rev() {
            let ancestor = zone.trim_to(n).to_lowercase().to_ascii();
            if matches!(self.trust_cache.get(&ancestor), Some(Trust::Insecure)) {
                return Ok(Trust::Insecure);
            }
        }
        let result = if zone.is_root() {
            self.anchored(zone, upstream, budget).await
        } else {
            Box::pin(self.delegated(zone, upstream, budget)).await
        };
        let t = match result {
            Ok(t) => t,
            Err(e @ ResolveError::Bogus(_)) => return Err(e),
            Err(e) if !matches!(upstream, Upstream::Recursion) => {
                tracing::debug!(zone = %zone, error = %e, "no DNSSEC chain via this upstream: insecure");
                return Ok(Trust::Insecure);
            }
            Err(e) => return Err(e),
        };
        self.trust_cache.insert(key, t.clone());
        Ok(t)
    }

    async fn anchored(
        &self,
        zone: &Name,
        upstream: &Upstream,
        budget: &mut u32,
    ) -> Result<Trust, ResolveError> {
        let anchors = self.anchors.lock().map(|a| a.trusted()).unwrap_or_default();
        if anchors.is_empty() {
            return Ok(Trust::Insecure);
        }
        let m = self
            .chain_fetch(zone, RecordType::DNSKEY, upstream, budget)
            .await?;
        let trust = zone_keys(
            zone,
            &m,
            |k| !k.revoke() && anchors.iter().any(|a| a.public_key() == k.public_key()),
            unix_now(),
        )?;
        // RFC 5011: every validated root DNSKEY RRset moves the anchors along.
        if let (Trust::Secure(keys), Ok(mut set)) = (&trust, self.anchors.lock()) {
            if set.observe(keys, u64::from(unix_now())) {
                tracing::info!(
                    anchors = set.trusted().len(),
                    "root trust anchors updated (RFC 5011)"
                );
            }
        }
        Ok(trust)
    }

    /// RFC 5011 state of the root anchors ([`crate::anchors::AnchorSet::encode`]).
    #[must_use]
    pub fn trust_anchor_state(&self) -> String {
        self.anchors.lock().map(|a| a.encode()).unwrap_or_default()
    }

    /// Restores a state saved by [`Self::trust_anchor_state`]; `false` = unusable, kept as configured.
    pub fn restore_trust_anchors(&self, state: &str) -> bool {
        let Some(set) = crate::anchors::AnchorSet::decode(state) else {
            return false;
        };
        if let Ok(mut a) = self.anchors.lock() {
            *a = set;
        }
        self.trust_cache.invalidate_all();
        true
    }

    /// Fetches and validates `DNSKEY .` now (RFC 5011 active refresh).
    pub async fn refresh_trust_anchors(&self) {
        self.trust_cache.invalidate(".");
        let mut budget = QUERY_BUDGET;
        if let Err(e) = self
            .trust(&Name::root(), &Upstream::Recursion, &mut budget)
            .await
        {
            tracing::warn!(error = %e, "root DNSKEY refresh failed");
        }
    }

    async fn delegated(
        &self,
        zone: &Name,
        upstream: &Upstream,
        budget: &mut u32,
    ) -> Result<Trust, ResolveError> {
        let now = unix_now();
        let m = self
            .chain_fetch(zone, RecordType::DS, upstream, budget)
            .await?;
        // DS comes in the answer, or in the authority section of a referral.
        let section = if m.answers.iter().any(|r| r.record_type() == RecordType::DS) {
            &m.answers
        } else {
            &m.authorities
        };
        let sets = rrsets(section);
        let ancestor = |p: &&Name| p.zone_of(zone) && *p != zone;
        if let Some(ds_set) = sets
            .iter()
            .find(|s| s.rtype == RecordType::DS && s.owner == zone)
        {
            let parent = signer(ds_set)
                .filter(ancestor)
                .map_or_else(|| zone.base_name(), Clone::clone);
            let keys = match self.trust(&parent, upstream, budget).await? {
                Trust::Insecure => return Ok(Trust::Insecure),
                Trust::Secure(keys) => keys,
            };
            verify(ds_set, &keys, now).ok_or(ResolveError::Bogus("invalid DS RRSIG"))?;
            let ds: Vec<&DS> = ds_set
                .records
                .iter()
                .filter_map(|r| match &r.data {
                    RData::DNSSEC(DNSSECRData::DS(d)) => Some(d),
                    _ => None,
                })
                .filter(|d| {
                    supported(d.algorithm())
                        && matches!(d.digest_type(), DigestType::SHA256 | DigestType::SHA384)
                })
                .collect();
            if ds.is_empty() {
                return Ok(Trust::Insecure); // RFC 4035 §5.2, RFC 6840 §5.2
            }
            let km = self
                .chain_fetch(zone, RecordType::DNSKEY, upstream, budget)
                .await?;
            return zone_keys(
                zone,
                &km,
                |k| {
                    let tag = k.calculate_key_tag().ok();
                    ds.iter().any(|d| {
                        Some(d.key_tag()) == tag
                            && d.algorithm() == k.algorithm()
                            && d.covers(zone, k).unwrap_or(false)
                    })
                },
                now,
            );
        }
        // No DS: the zone that answered (signer, else SOA owner) must prove its absence.
        let auth = rrsets(&m.authorities);
        let parent = auth
            .iter()
            .filter_map(signer)
            .chain(
                auth.iter()
                    .filter(|s| s.rtype == RecordType::SOA)
                    .map(|s| s.owner),
            )
            .find(ancestor)
            .map_or_else(|| zone.base_name(), Clone::clone);
        let keys = match self.trust(&parent, upstream, budget).await? {
            Trust::Insecure => return Ok(Trust::Insecure),
            Trust::Secure(keys) => keys,
        };
        let (nsecs, hashed) = denials(&m.authorities, &parent, &keys, now);
        match ds_absence(zone, &parent, &nsecs, &hashed) {
            Some(Absence::NotACut) => Ok(Trust::Secure(keys)),
            Some(Absence::Unsigned) => Ok(Trust::Insecure),
            None => Err(ResolveError::Bogus("absence of DS not proven")),
        }
    }

    /// One DNSKEY/DS query for the chain, counted against the validation budget.
    async fn chain_fetch(
        &self,
        name: &Name,
        qtype: RecordType,
        upstream: &Upstream,
        budget: &mut u32,
    ) -> Result<Message, ResolveError> {
        if *budget == 0 {
            return Err(ResolveError::Budget);
        }
        *budget -= 1;
        // Stub masters only serve their own zone: the apex DS and everything above come from recursion.
        let recursion = Upstream::Recursion;
        let route = match upstream {
            Upstream::Stub { apex, .. } => match name_from_wire(apex) {
                Ok(apex) if apex.zone_of(name) && !(qtype == RecordType::DS && apex == *name) => {
                    upstream
                }
                _ => &recursion,
            },
            _ => upstream,
        };
        self.fetch(name, qtype, route, true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec3_hash_matches_rfc5155_appendix_a() {
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        let name = Name::from_ascii("example.").expect("name");
        let hash = Nsec3HashAlgorithm::SHA1
            .hash(&salt, &name, 12)
            .expect("hash");
        assert_eq!(
            base32hex(b"0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM").as_deref(),
            Some(hash.as_ref())
        );
        assert!(base32hex(b"w").is_none());
    }

    #[test]
    fn canonical_cover_wraps_at_the_apex() {
        let n = |s: &str| Name::from_ascii(s).expect("name");
        assert!(covers(&n("a.test."), &n("c.test."), &n("b.test.")));
        assert!(!covers(&n("a.test."), &n("c.test."), &n("d.test.")));
        assert!(covers(&n("z.test."), &n("test."), &n("zz.test.")));
        assert_eq!(common(&n("x.y.test."), &n("z.y.test.")), n("y.test."));
    }
}
