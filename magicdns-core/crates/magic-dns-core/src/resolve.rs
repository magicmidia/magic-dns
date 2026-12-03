//! Authoritative answering from LMDB (docs/02 §5.2 step 5). Allocation-free: the query buffer is
//! rewritten in place and every RDATA is copied straight from the archived `RRset`.

use heed::RoTxn;

use crate::encode::rtype;
use crate::name::ReversedKey;
use crate::store::{ArchivedRRSet, ArchivedZoneHeader, Store, ZoneKind};
use crate::wire::{self, Owner, ParseError, ResponseWriter, Section, rcode};

const CLASS_IN: u16 = 1;
const TYPE_DS: u16 = 43;
const TYPE_ANY: u16 = 255;
const TYPE_HINFO: u16 = 13;
/// HINFO "RFC8482" "" (RFC 8482 §4.2).
const RFC8482_HINFO: &[u8] = b"\x07RFC8482\x00";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// What to do with a query after the local (authoritative) step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Response of this length was written in place.
    Respond(usize),
    /// Drop silently (not a query / too short).
    Drop,
    /// Needs an upstream: the buffer still holds the untouched query. Allocation-free, so cache hits
    /// stay allocation-free; [upstream] materialises the destinations on a miss.
    Upstream(Route),
}

/// Which upstream serves a query that is not answered locally (docs/09, Onda 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// No local zone: full recursion.
    Recursion,
    /// Forward/stub zone (in `view`) whose apex is the suffix of `apex_labels` labels of the QNAME.
    Zone {
        kind: ZoneKind,
        apex_labels: usize,
        view: u16,
    },
    /// A/AAAA of a name with an ALIAS (docs/14 §3): flattened by the resolver, see [`alias_target`].
    Alias { view: u16, apex_labels: usize },
}

/// Materialised upstream (miss path only: allocates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// Conditional forwarding (RD=1) to these destinations.
    Forward(Vec<String>),
    /// Non-recursive queries (RD=0) to the zone's authoritative servers, starting at the zone apex
    /// (wire format, lowercase) so referrals below it are followed.
    Stub { apex: Vec<u8>, servers: Vec<String> },
    /// Full iterative resolution.
    Recursion,
}

/// Builds the [Upstream] for `route` from the query in `query` (miss path).
#[must_use]
pub fn upstream(store: &Store, query: &[u8], route: Route) -> Option<Upstream> {
    let Route::Zone {
        kind,
        apex_labels,
        view,
    } = route
    else {
        return matches!(route, Route::Recursion).then_some(Upstream::Recursion);
    };
    let parsed = wire::parse_query(query).ok()?;
    let key = ReversedKey::from_wire(parsed.qname)?;
    let txn = store.read_txn().ok()?;
    let header = store.zone_header_in(&txn, view, key.suffix(apex_labels))?;
    let targets: Vec<String> = header
        .forwarders
        .iter()
        .map(|f| f.as_str().to_owned())
        .collect();
    Some(match kind {
        ZoneKind::Forward => Upstream::Forward(targets),
        ZoneKind::Stub => Upstream::Stub {
            apex: parsed.qname[key.wire_offset(apex_labels)..].to_ascii_lowercase(),
            servers: targets,
        },
        ZoneKind::Native | ZoneKind::Slave | ZoneKind::Catalog => return None,
    })
}

/// The ALIAS behind a [`Route::Alias`] (miss path only: allocates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// Target name, wire form.
    pub target: Vec<u8>,
    /// TTL of the ALIAS record: no flattened answer is cached longer than it.
    pub ttl: u32,
    /// Offset of the owner zone's apex in the question name (owner of the SOA of a NODATA answer).
    pub apex_offset: usize,
    /// SOA RDATA of the owner zone and its negative TTL (RFC 2308), for NODATA answers.
    pub soa: Vec<u8>,
    pub negative_ttl: u32,
}

impl Alias {
    /// Writes a flattened answer: `records` (RDATA + TTL of the target's `qtype` set) under the
    /// question name with TTLs capped by the ALIAS TTL, or NODATA with the owner zone's SOA.
    pub fn write<'r>(
        &self,
        w: &mut ResponseWriter<'_>,
        qtype: u16,
        records: impl Iterator<Item = (u32, &'r [u8])>,
    ) {
        w.set_authoritative(true);
        let mut any = false;
        for (ttl, rdata) in records {
            any = true;
            if !w.push(
                Section::Answer,
                Owner::Question(0),
                qtype,
                ttl.min(self.ttl),
                rdata,
            ) {
                return;
            }
        }
        if !any {
            w.push(
                Section::Authority,
                Owner::Question(self.apex_offset),
                rtype::SOA,
                self.negative_ttl.min(self.ttl),
                &self.soa,
            );
        }
    }
}

/// The ALIAS behind [`Route::Alias`] (miss path only: allocates).
#[must_use]
pub fn alias_target(store: &Store, query: &[u8], route: Route) -> Option<Alias> {
    let Route::Alias { view, apex_labels } = route else {
        return None;
    };
    let parsed = wire::parse_query(query).ok()?;
    let key = ReversedKey::from_wire(parsed.qname)?;
    let txn = store.read_txn().ok()?;
    let apex = key.suffix(apex_labels);
    let mut wild = [0u8; WILDCARD_BUF];
    let owner = wildcard_owner(store, &txn, view, apex, apex_labels, &key, &mut wild)
        .map_or(key.as_bytes(), |(len, _)| &wild[..len]);
    let set = store.rrset_in(&txn, view, apex, owner, rtype::ALIAS)?;
    let header = store.zone_header_in(&txn, view, apex)?;
    Some(Alias {
        target: set.rdatas.first()?.to_vec(),
        ttl: set.ttl.to_native(),
        apex_offset: key.wire_offset(apex_labels),
        soa: header.soa.to_vec(),
        negative_ttl: header.negative_ttl.to_native(),
    })
}

/// ALIAS whose target lives in a local native/secondary zone (docs/14 §3): answered from LMDB in the
/// client's view (then the default one, unless the view is isolated: `inherit = false`), without the
/// resolver — local targets need no Internet and can never loop back. The target's own CNAME/ALIAS is
/// not chased here (NODATA). `None` = not local.
#[must_use]
pub fn alias_local(
    store: &Store,
    client_view: u16,
    inherit: bool,
    buf: &mut [u8],
    len: usize,
    transport: Transport,
    alias: &Alias,
) -> Option<usize> {
    let query = wire::parse_query(&buf[..len]).ok()?;
    let (qtype, meta) = (query.qtype, query.meta());
    let key = ReversedKey::from_wire(&alias.target)?;
    let txn = store.read_txn().ok()?;
    let closest = |view: u16| {
        (1..=key.labels())
            .rev()
            .find(|&n| store.zone_header_in(&txn, view, key.suffix(n)).is_some())
            .map(|n| (view, n))
    };
    let (view, labels) = closest(client_view).or_else(|| {
        (inherit && client_view != crate::store::DEFAULT_VIEW)
            .then(|| closest(crate::store::DEFAULT_VIEW))
            .flatten()
    })?;
    let apex = key.suffix(labels);
    let header = store.zone_header_in(&txn, view, apex)?;
    if !matches!(
        ZoneKind::from_u8(header.kind),
        ZoneKind::Native | ZoneKind::Slave
    ) || store
        .rrset_in(&txn, view, apex, key.as_bytes(), rtype::CNAME)
        .is_some()
    {
        return None; // forward/stub zone or a CNAME chain: the resolver follows it
    }
    let limit = match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::udp_payload())),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    };
    let set = store.rrset_in(&txn, view, apex, key.as_bytes(), qtype);
    let mut w = ResponseWriter::new(buf, &meta, limit);
    let ttl = set.map_or(0, |s| s.ttl.to_native());
    alias.write(
        &mut w,
        qtype,
        set.into_iter()
            .flat_map(|s| s.rdatas.iter())
            .map(|r| (ttl, r.as_slice())),
    );
    Some(w.finish())
}

/// Authoritative-only answer (no recursion): kept for diagnostics and tests.
/// Returns the response length, or `None` when the packet must be dropped silently.
#[must_use]
pub fn answer(store: &Store, buf: &mut [u8], len: usize, transport: Transport) -> Option<usize> {
    match answer_with(
        store,
        crate::store::DEFAULT_VIEW,
        buf,
        len,
        transport,
        false,
    ) {
        Outcome::Respond(n) => Some(n),
        Outcome::Drop | Outcome::Upstream(_) => None,
    }
}

/// Answers from local zones or tells the caller which upstream to use. `recursion_allowed` is the
/// client ACL decision: without it, forward/stub zones and unknown names are REFUSED (no open resolver).
/// Names outside the client view's zones fall back to the default view.
#[must_use]
pub fn answer_with(
    store: &Store,
    client_view: u16,
    buf: &mut [u8],
    len: usize,
    transport: Transport,
    recursion_allowed: bool,
) -> Outcome {
    answer_in(
        store,
        client_view,
        true,
        buf,
        len,
        transport,
        recursion_allowed,
        true,
        &|_| false,
    )
}

/// [`answer_with`] where `inherit = false` (isolated view, docs/16 A5) never falls back to the default
/// view: names outside the view's zones are answered as if no zone existed (recursion or REFUSED).
/// Catalog zones (RFC 9432 §7) answer only clients `catalog_peer` accepts for that zone (its transfer
/// allow-list); everyone else gets REFUSED. `minimal = false` (`[hardening] minimal_responses`) adds
/// the zone's NS (authority) and their in-zone addresses (additional) to positive answers.
#[must_use]
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // one linear pipeline (parse → zone → RRset → write); splitting it adds borrows, not clarity
pub fn answer_in(
    store: &Store,
    client_view: u16,
    inherit: bool,
    buf: &mut [u8],
    len: usize,
    transport: Transport,
    recursion_allowed: bool,
    minimal: bool,
    catalog_peer: &dyn Fn(&ArchivedZoneHeader) -> bool,
) -> Outcome {
    let query = match wire::parse_query(&buf[..len]) {
        Ok(q) => q,
        Err(ParseError::Malformed) => return Outcome::Respond(wire::formerr_header(buf)),
        Err(ParseError::TooShort | ParseError::NotAQuery) => return Outcome::Drop,
    };
    // Copy the small parts we need before the buffer is rewritten.
    let mut qname = [0u8; crate::name::MAX_NAME];
    let qname_len = query.qname.len();
    qname[..qname_len].copy_from_slice(query.qname);
    let qname = &qname[..qname_len];
    let qtype = query.qtype;
    let (opcode, qclass, meta) = (query.opcode, query.qclass, query.meta());

    // RD=0 or meta-queries (IXFR/AXFR/ANY) never go upstream: no cache snooping, no pointless fetches.
    let recursion_allowed =
        recursion_allowed && meta.recursion_desired && !matches!(qtype, 251 | 252 | TYPE_ANY);

    if opcode != 0 {
        return Outcome::Respond(wire::error_response(buf, &meta, rcode::NOTIMP));
    }
    if qclass != CLASS_IN {
        return Outcome::Respond(wire::error_response(buf, &meta, rcode::REFUSED));
    }
    // Names we cannot key (e.g. a NUL byte inside a label) can never exist in our zones.
    let Some(key) = ReversedKey::from_wire(qname) else {
        return Outcome::Respond(wire::error_response(buf, &meta, rcode::REFUSED));
    };
    let Ok(txn) = store.read_txn() else {
        return Outcome::Respond(wire::error_response(buf, &meta, rcode::SERVFAIL));
    };

    let limit = match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::udp_payload())),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    };

    if meta.edns.is_some_and(|e| e.version != 0) {
        // RFC 6891 §6.1.3: unsupported EDNS version → BADVERS (extended RCODE 16).
        let mut w = ResponseWriter::new(buf, &meta, limit);
        w.set_extended_rcode(wire::rcode::BADVERS);
        return Outcome::Respond(w.finish());
    }

    // Closest enclosing zone: longest suffix with a zone header, in the client's view first and in the
    // default view otherwise (views overlay the default one, docs/14 §1).
    let closest = |view: u16| {
        (1..=key.labels()).rev().find_map(|n| {
            store
                .zone_header_in(&txn, view, key.suffix(n))
                .map(|h| (view, n, h))
        })
    };
    let found = closest(client_view).or_else(|| {
        (inherit && client_view != crate::store::DEFAULT_VIEW)
            .then(|| closest(crate::store::DEFAULT_VIEW))
            .flatten()
    });
    let Some((view, apex_labels, header)) = found else {
        return if recursion_allowed {
            Outcome::Upstream(Route::Recursion)
        } else {
            Outcome::Respond(wire::error_response(buf, &meta, rcode::REFUSED))
        };
    };

    // forward/stub zones are served by their destinations (docs/09).
    let kind = ZoneKind::from_u8(header.kind);
    if matches!(kind, ZoneKind::Forward | ZoneKind::Stub) {
        if !recursion_allowed {
            return Outcome::Respond(wire::error_response(buf, &meta, rcode::REFUSED));
        }
        return Outcome::Upstream(Route::Zone {
            kind,
            apex_labels,
            view,
        });
    }

    if kind == ZoneKind::Catalog && !catalog_peer(header) {
        return Outcome::Respond(wire::error_response(buf, &meta, rcode::REFUSED));
    }
    let apex = key.suffix(apex_labels);
    // ALIAS flattening (docs/14 §3): A/AAAA asked at an ALIAS owner without its own A/AAAA. Decided
    // before the writer touches the buffer, which must still hold the query for the slow path. Zones
    // flagged ALIAS-free at ingestion skip both lookups.
    if matches!(qtype, rtype::A | rtype::AAAA) && header.may_have_alias() {
        let mut wild = [0u8; WILDCARD_BUF];
        let owner = wildcard_owner(store, &txn, view, apex, apex_labels, &key, &mut wild)
            .map_or(key.as_bytes(), |(len, _)| &wild[..len]);
        if store.rrset_in(&txn, view, apex, owner, qtype).is_none()
            && store
                .rrset_in(&txn, view, apex, owner, rtype::ALIAS)
                .is_some()
        {
            return Outcome::Upstream(Route::Alias { view, apex_labels });
        }
    }
    // DNSSEC data only for DO=1 queries of signed zones (docs/12 §2.3).
    let dnssec = meta.edns.is_some_and(|e| e.dnssec_ok) && header.signed;
    let mut w = ResponseWriter::new(buf, &meta, limit);
    w.set_recursion_available(recursion_allowed);
    let ctx = Ctx {
        store,
        view,
        txn: &txn,
        key: &key,
        apex: key.suffix(apex_labels),
        apex_labels,
        qname,
        zone: header,
        header: dnssec.then_some(header),
    };

    // Delegation below the apex (RFC 1034 §4.3.2 step 3b). DS at the cut belongs to the parent.
    for n in apex_labels + 1..=key.labels() {
        if n == key.labels() && qtype == TYPE_DS {
            break;
        }
        if let Some(ns) = ctx.rrset(key.suffix(n), rtype::NS) {
            ctx.referral(&mut w, n, ns);
            ctx.delegation_proof(&mut w, n);
            return Outcome::Respond(w.finish());
        }
    }

    w.set_authoritative(true);
    let name = key.as_bytes();
    if qtype == TYPE_ANY {
        // RFC 8482 §4.2: answer ANY with a synthesized HINFO instead of every RRset.
        if store.name_exists_in(&txn, view, ctx.apex, name) {
            w.push(
                Section::Answer,
                Owner::Question(0),
                TYPE_HINFO,
                3600,
                RFC8482_HINFO,
            );
            return Outcome::Respond(w.finish());
        }
    } else {
        // The private ALIAS type is never answered as such.
        if let Some(set) = ctx.rrset(name, qtype).filter(|_| qtype != rtype::ALIAS) {
            push_set(&mut w, Section::Answer, Owner::Question(0), qtype, set);
            ctx.sigs(&mut w, Section::Answer, Owner::Question(0), name, qtype);
            if !(minimal || (qtype == rtype::NS && name == ctx.apex)) {
                ctx.apex_ns(&mut w);
            }
            return Outcome::Respond(w.finish());
        }
        if qtype != rtype::CNAME {
            if let Some(set) = ctx.rrset(name, rtype::CNAME) {
                push_set(
                    &mut w,
                    Section::Answer,
                    Owner::Question(0),
                    rtype::CNAME,
                    set,
                );
                ctx.sigs(
                    &mut w,
                    Section::Answer,
                    Owner::Question(0),
                    name,
                    rtype::CNAME,
                );
                return Outcome::Respond(w.finish());
            }
        }
    }

    // Wildcard synthesis (RFC 4592): only for names that do not exist (an empty non-terminal blocks it).
    let mut wild = [0u8; WILDCARD_BUF];
    if let Some((len, ce)) =
        wildcard_owner(store, &txn, view, ctx.apex, apex_labels, &key, &mut wild)
    {
        ctx.wildcard(&mut w, &wild[..len], ce, qtype);
        return Outcome::Respond(w.finish());
    }
    // Negative answer with the zone SOA (RFC 2308).
    let exists = store.name_exists_in(&txn, view, ctx.apex, name);
    if !exists {
        w.set_rcode(rcode::NXDOMAIN);
    }
    ctx.soa(&mut w);
    ctx.negative_proof(&mut w, exists);
    Outcome::Respond(w.finish())
}
/// Key buffer of a wildcard owner (`*` label appended to a reversed key).
const WILDCARD_BUF: usize = crate::name::MAX_NAME + 2;

/// Labels of the closest encloser of `key` (RFC 4592 §3.3.1): the longest existing ancestor, at least
/// the apex.
fn closest_encloser(
    store: &Store,
    txn: &RoTxn<'_>,
    view: u16,
    apex: &[u8],
    apex_labels: usize,
    key: &ReversedKey,
) -> usize {
    (apex_labels..key.labels())
        .rev()
        .find(|&n| store.name_exists_in(txn, view, apex, key.suffix(n)))
        .unwrap_or(apex_labels)
}

/// The wildcard `*.<closest encloser>` that synthesizes answers for `key` (written in `out`, as
/// `(key length, closest encloser labels)`), when `key` does not exist and that wildcard does.
fn wildcard_owner(
    store: &Store,
    txn: &RoTxn<'_>,
    view: u16,
    apex: &[u8],
    apex_labels: usize,
    key: &ReversedKey,
    out: &mut [u8; WILDCARD_BUF],
) -> Option<(usize, usize)> {
    if key.labels() <= apex_labels || store.name_exists_in(txn, view, apex, key.as_bytes()) {
        return None;
    }
    let ce = closest_encloser(store, txn, view, apex, apex_labels, key);
    let len = suffix_label(out, key.suffix(ce), b"*")?;
    store
        .name_exists_in(txn, view, apex, &out[..len])
        .then_some((len, ce))
}

struct Ctx<'a, 't> {
    store: &'a Store,
    view: u16,
    txn: &'a RoTxn<'t>,
    key: &'a ReversedKey,
    apex: &'a [u8],
    apex_labels: usize,
    /// QNAME in wire form (suffixes of it are the owner names of ancestors).
    qname: &'a [u8],
    /// Header of the zone answering.
    zone: &'a ArchivedZoneHeader,
    /// The zone header when DNSSEC records must be added to this response.
    header: Option<&'a ArchivedZoneHeader>,
}

impl Ctx<'_, '_> {
    fn rrset(&self, name: &[u8], qtype: u16) -> Option<&ArchivedRRSet> {
        self.store
            .rrset_in(self.txn, self.view, self.apex, name, qtype)
    }

    fn soa(&self, w: &mut ResponseWriter<'_>) {
        let owner = Owner::Question(self.key.wire_offset(self.apex_labels));
        w.push(
            Section::Authority,
            owner,
            rtype::SOA,
            self.zone.negative_ttl.to_native(),
            self.zone.soa.as_slice(),
        );
        self.sigs(w, Section::Authority, owner, self.apex, rtype::SOA);
    }

    /// Non-minimal answers: the apex NS (signed) in authority, their in-zone addresses in additional.
    fn apex_ns(&self, w: &mut ResponseWriter<'_>) {
        if let Some(ns) = self.rrset(self.apex, rtype::NS) {
            self.referral(w, self.apex_labels, ns);
            let owner = Owner::Question(self.key.wire_offset(self.apex_labels));
            self.sigs(w, Section::Authority, owner, self.apex, rtype::NS);
        }
    }

    /// Referral: NS at the cut in authority (not authoritative), in-zone glue in additional.
    fn referral(&self, w: &mut ResponseWriter<'_>, cut_labels: usize, ns: &ArchivedRRSet) {
        push_set(
            w,
            Section::Authority,
            Owner::Question(self.key.wire_offset(cut_labels)),
            rtype::NS,
            ns,
        );
        for target in ns.rdatas.iter() {
            let Some(target_key) = ReversedKey::from_wire(target.as_slice()) else {
                continue;
            };
            // Only glue under the zone we serve; anything else is out-of-bailiwick.
            if !target_key.as_bytes().starts_with(self.apex) {
                continue;
            }
            for glue_type in [rtype::A, rtype::AAAA] {
                if let Some(glue) = self.rrset(target_key.as_bytes(), glue_type) {
                    push_set(
                        w,
                        Section::Additional,
                        Owner::Wire(target.as_slice()),
                        glue_type,
                        glue,
                    );
                }
            }
        }
    }
}
const TYPE_RRSIG: u16 = 46;
const TYPE_NSEC: u16 = 47;
const TYPE_NSEC3: u16 = 50;

/// DNSSEC additions (docs/12 §2.3). All no-ops unless `header` is set (DO=1 on a signed zone).
impl Ctx<'_, '_> {
    /// RRSIGs at `name` covering `covered`, with their original TTL.
    fn sigs(
        &self,
        w: &mut ResponseWriter<'_>,
        section: Section,
        owner: Owner<'_>,
        name: &[u8],
        covered: u16,
    ) {
        if self.header.is_none() {
            return;
        }
        let Some(set) = self.rrset(name, TYPE_RRSIG) else {
            return;
        };
        for sig in set.rdatas.iter() {
            let sig = sig.as_slice();
            if sig.len() > 8 && u16::from_be_bytes([sig[0], sig[1]]) == covered {
                let ttl = u32::from_be_bytes([sig[4], sig[5], sig[6], sig[7]]);
                if !w.push(section, owner, TYPE_RRSIG, ttl, sig) {
                    return;
                }
            }
        }
    }

    /// A signed `RRset` of `rtype` at `name_key` (owner given in wire form) into the authority section.
    fn push_signed(
        &self,
        w: &mut ResponseWriter<'_>,
        owner_wire: &[u8],
        name_key: &[u8],
        rtype: u16,
    ) {
        if let Some(set) = self.rrset(name_key, rtype) {
            push_set(w, Section::Authority, Owner::Wire(owner_wire), rtype, set);
            self.sigs(
                w,
                Section::Authority,
                Owner::Wire(owner_wire),
                name_key,
                rtype,
            );
        }
    }

    /// Referral of a signed zone: the DS `RRset`, or proof that there is none (insecure delegation).
    fn delegation_proof(&self, w: &mut ResponseWriter<'_>, cut_labels: usize) {
        let Some(header) = self.header else {
            return;
        };
        let cut_key = self.key.suffix(cut_labels);
        let cut_wire = &self.qname[self.key.wire_offset(cut_labels)..];
        if self.rrset(cut_key, 43).is_some() {
            self.push_signed(w, cut_wire, cut_key, 43);
        } else if header.nsec3.is_some() {
            let mut seen = Seen::default();
            if !self.nsec3_proof(w, cut_wire, true, &mut seen) {
                // Opt-out: no NSEC3 at the cut (RFC 5155 §7.2.7).
                self.nsec3_opt_out_proof(w, cut_labels, &mut seen);
            }
        } else {
            self.nsec_proof(w, cut_key, &mut Seen::default());
        }
    }

    /// Answer synthesized from the wildcard `wild` (key) for a QNAME whose closest encloser has `ce`
    /// labels: its `qtype`/CNAME set under the QNAME, or NODATA. Signed zones add the RRSIGs of the
    /// wildcard set (their *Labels* field already omits the `*`) and the denial proofs.
    fn wildcard(&self, w: &mut ResponseWriter<'_>, wild: &[u8], ce: usize, qtype: u16) {
        let found = if qtype == TYPE_ANY {
            w.push(
                Section::Answer,
                Owner::Question(0),
                TYPE_HINFO,
                3600,
                RFC8482_HINFO,
            );
            true
        } else {
            [qtype, rtype::CNAME]
                .into_iter()
                .filter(|&t| t != rtype::ALIAS)
                .take(if qtype == rtype::CNAME { 1 } else { 2 })
                .find_map(|t| self.rrset(wild, t).map(|set| (t, set)))
                .is_some_and(|(t, set)| {
                    push_set(w, Section::Answer, Owner::Question(0), t, set);
                    self.sigs(w, Section::Answer, Owner::Question(0), wild, t);
                    true
                })
        };
        if !found {
            self.soa(w);
        }
        self.wildcard_proof(w, wild, ce, !found);
    }

    /// The QNAME (its next closer name) does not exist (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6); for a
    /// NODATA also that the wildcard lacks the type (RFC 4035 §3.1.3.4, RFC 5155 §7.2.5).
    fn wildcard_proof(&self, w: &mut ResponseWriter<'_>, wild: &[u8], ce: usize, nodata: bool) {
        let Some(header) = self.header else {
            return;
        };
        let mut seen = Seen::default();
        if header.nsec3.is_some() {
            let ce_wire = &self.qname[self.key.wire_offset(ce)..];
            if nodata {
                self.nsec3_proof(w, ce_wire, true, &mut seen);
            }
            self.nsec3_proof(
                w,
                &self.qname[self.key.wire_offset(ce + 1)..],
                false,
                &mut seen,
            );
            if nodata {
                let mut wildcard = [0u8; 256];
                if let Some(len) = prefix_label(&mut wildcard, b"*", ce_wire) {
                    self.nsec3_proof(w, &wildcard[..len], true, &mut seen);
                }
            }
        } else {
            self.nsec_proof(w, self.key.as_bytes(), &mut seen);
            if nodata {
                self.nsec_proof(w, wild, &mut seen);
            }
        }
    }

    /// NODATA (`exists`) or NXDOMAIN proofs after the SOA.
    fn negative_proof(&self, w: &mut ResponseWriter<'_>, exists: bool) {
        let Some(header) = self.header else {
            return;
        };
        let name = self.key.as_bytes();
        // The same denial record can prove several things (e.g. next closer and *.CE): send it once.
        let mut seen = Seen::default();
        if header.nsec3.is_some() {
            if exists {
                // No NSEC3 of its own: an insecure delegation in an opt-out zone (DS NODATA, §7.2.4).
                if !self.nsec3_proof(w, self.qname, true, &mut seen) {
                    self.nsec3_opt_out_proof(w, self.key.labels(), &mut seen);
                }
                return;
            }
            // Closest-encloser proof (RFC 5155 §7.2.2): CE matches, next closer and *.CE are covered.
            let ce = (self.apex_labels..self.key.labels())
                .rev()
                .find(|&n| {
                    self.store
                        .name_exists_in(self.txn, self.view, self.apex, self.key.suffix(n))
                })
                .unwrap_or(self.apex_labels);
            let ce_wire = &self.qname[self.key.wire_offset(ce)..];
            self.nsec3_proof(w, ce_wire, true, &mut seen);
            self.nsec3_proof(
                w,
                &self.qname[self.key.wire_offset(ce + 1)..],
                false,
                &mut seen,
            );
            let mut wildcard = [0u8; 256];
            if let Some(len) = prefix_label(&mut wildcard, b"*", ce_wire) {
                self.nsec3_proof(w, &wildcard[..len], false, &mut seen);
            }
        } else {
            // NSEC: the record at (or covering) the name; for NXDOMAIN also the one covering *.CE.
            self.nsec_proof(w, name, &mut seen);
            if !exists {
                let ce = (self.apex_labels..self.key.labels())
                    .rev()
                    .find(|&n| {
                        self.store.name_exists_in(
                            self.txn,
                            self.view,
                            self.apex,
                            self.key.suffix(n),
                        )
                    })
                    .unwrap_or(self.apex_labels);
                let mut wildcard = [0u8; crate::name::MAX_NAME + 2];
                let ce_key = self.key.suffix(ce);
                if let Some(len) = suffix_label(&mut wildcard, ce_key, b"*") {
                    self.nsec_proof(w, &wildcard[..len], &mut seen);
                }
            }
        }
    }

    /// The NSEC owned by `name_key`, or the one covering it (closest preceding owner).
    fn nsec_proof(&self, w: &mut ResponseWriter<'_>, name_key: &[u8], seen: &mut Seen) {
        let Some(header) = self.header else {
            return;
        };
        let owners = &header.denial;
        if owners.is_empty() {
            return;
        }
        let i = match owners.binary_search_by(|o| o.as_slice().cmp(name_key)) {
            Ok(i) => i,
            Err(0) => owners.len() - 1,
            Err(i) => i - 1,
        };
        if !seen.insert(i) {
            return;
        }
        let owner_key = owners[i].as_slice();
        let mut wire = [0u8; 256];
        if let Some(len) = reversed_to_wire(owner_key, &mut wire) {
            self.push_signed(w, &wire[..len], owner_key, TYPE_NSEC);
        }
    }

    /// Closest provable encloser of the QNAME suffix of `labels` labels: its matching NSEC3 and the
    /// one covering the next closer name, whose opt-out flag proves the missing delegation unsigned.
    fn nsec3_opt_out_proof(&self, w: &mut ResponseWriter<'_>, labels: usize, seen: &mut Seen) {
        for n in (self.apex_labels..labels).rev() {
            let wire = &self.qname[self.key.wire_offset(n)..];
            if self.nsec3_proof(w, wire, true, seen) {
                self.nsec3_proof(w, &self.qname[self.key.wire_offset(n + 1)..], false, seen);
                return;
            }
        }
    }

    /// The NSEC3 matching `name_wire` (`matching`) or covering its hash. `false` = none exists.
    fn nsec3_proof(
        &self,
        w: &mut ResponseWriter<'_>,
        name_wire: &[u8],
        matching: bool,
        seen: &mut Seen,
    ) -> bool {
        let Some(header) = self.header else {
            return false;
        };
        let (Some(params), hashes) = (header.nsec3.as_ref(), &header.denial) else {
            return false;
        };
        if hashes.is_empty() {
            return false;
        }
        let hash = nsec3_hash(
            name_wire,
            params.salt.as_slice(),
            params.iterations.to_native(),
        );
        let i = match hashes.binary_search_by(|h| h.as_slice().cmp(hash.as_ref())) {
            Ok(i) => i,
            Err(_) if matching => return false, // nothing matches: the proof cannot be given
            Err(0) => hashes.len() - 1,
            Err(i) => i - 1,
        };
        if !seen.insert(i) {
            return true;
        }
        let mut label = [0u8; 64];
        let label_len = base32hex(hashes[i].as_slice(), &mut label);
        // Owner wire: <hash>.<apex>; key: apex key + label + NUL.
        let apex_wire = &self.qname[self.key.wire_offset(self.apex_labels)..];
        let mut wire = [0u8; 256];
        let Some(len) = prefix_label(&mut wire, &label[..label_len], apex_wire) else {
            return true;
        };
        let mut key = [0u8; crate::name::MAX_NAME + 2];
        let Some(key_len) = suffix_label(&mut key, self.apex, &label[..label_len]) else {
            return true;
        };
        self.push_signed(w, &wire[..len], &key[..key_len], TYPE_NSEC3);
        true
    }
}

/// NSEC3 hash (RFC 5155 §5): SHA-1 over the lowercase wire name and salt, iterated.
fn nsec3_hash(name_wire: &[u8], salt: &[u8], iterations: u16) -> ring::digest::Digest {
    use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
    let mut lower = [0u8; 256];
    let n = name_wire.len().min(256);
    for (dst, src) in lower.iter_mut().zip(&name_wire[..n]) {
        *dst = src.to_ascii_lowercase();
    }
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&lower[..n]);
    ctx.update(salt);
    let mut digest = ctx.finish();
    for _ in 0..iterations {
        let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(digest.as_ref());
        ctx.update(salt);
        digest = ctx.finish();
    }
    digest
}

/// Lowercase base32hex of `bytes` into `out`; returns the length.
fn base32hex(bytes: &[u8], out: &mut [u8; 64]) -> usize {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let (mut len, mut buffer, mut bits) = (0, 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 && len < out.len() {
            bits -= 5;
            out[len] = ALPHABET[((buffer >> bits) & 31) as usize];
            len += 1;
        }
    }
    if bits > 0 && len < out.len() {
        out[len] = ALPHABET[((buffer << (5 - bits)) & 31) as usize];
        len += 1;
    }
    len
}

/// `label` + `wire` (a wire name) into `out`.
fn prefix_label(out: &mut [u8], label: &[u8], wire: &[u8]) -> Option<usize> {
    let len = 1 + label.len() + wire.len();
    if label.len() > 63 || len > out.len() {
        return None;
    }
    out[0] = u8::try_from(label.len()).ok()?;
    out[1..=label.len()].copy_from_slice(label);
    out[1 + label.len()..len].copy_from_slice(wire);
    Some(len)
}

/// Reversed key of `label.<parent>`: parent key + label + NUL.
fn suffix_label(out: &mut [u8], parent_key: &[u8], label: &[u8]) -> Option<usize> {
    let len = parent_key.len() + label.len() + 1;
    if len > out.len() {
        return None;
    }
    out[..parent_key.len()].copy_from_slice(parent_key);
    out[parent_key.len()..len - 1].copy_from_slice(label);
    out[len - 1] = 0;
    Some(len)
}

/// Reversed key (`com\0example\0www\0`) → wire name (`\3www\7example\3com\0`).
fn reversed_to_wire(key: &[u8], out: &mut [u8; 256]) -> Option<usize> {
    let mut len = 0;
    for label in key.split(|b| *b == 0).filter(|l| !l.is_empty()).rev() {
        let end = len + 1 + label.len();
        if label.len() > 63 || end >= out.len() {
            return None;
        }
        out[len] = u8::try_from(label.len()).ok()?;
        out[len + 1..end].copy_from_slice(label);
        len = end;
    }
    out[len] = 0;
    Some(len + 1)
}

fn push_set(
    w: &mut ResponseWriter<'_>,
    section: Section,
    owner: Owner<'_>,
    qtype: u16,
    set: &ArchivedRRSet,
) {
    let ttl = set.ttl.to_native();
    for rdata in set.rdatas.iter() {
        if !w.push(section, owner, qtype, ttl, rdata.as_slice()) {
            break;
        }
    }
}

/// Denial records already in a response (at most three per proof, no allocation).
#[derive(Default)]
struct Seen([usize; 3], usize);

impl Seen {
    /// `false` when `i` was already sent.
    fn insert(&mut self, i: usize) -> bool {
        if self.0[..self.1].contains(&i) {
            return false;
        }
        if self.1 < self.0.len() {
            self.0[self.1] = i;
            self.1 += 1;
        }
        true
    }
}
