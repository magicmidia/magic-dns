//! Authoritative answering from LMDB (docs/02 §5.2 step 5). Allocation-free: the query buffer is
//! rewritten in place and every RDATA is copied straight from the archived `RRset`.

use heed::RoTxn;

use crate::encode::rtype;
use crate::name::ReversedKey;
use crate::store::{ArchivedRRSet, Store};
use crate::wire::{self, Owner, ParseError, ResponseWriter, Section, rcode};

const CLASS_IN: u16 = 1;
const TYPE_DS: u16 = 43;
const TYPE_ANY: u16 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// Answers the query held in `buf[..len]`, writing the response into `buf`.
/// Returns the response length, or `None` when the packet must be dropped silently.
#[must_use]
pub fn answer(store: &Store, buf: &mut [u8], len: usize, transport: Transport) -> Option<usize> {
    let query = match wire::parse_query(&buf[..len]) {
        Ok(q) => q,
        Err(ParseError::Malformed) => return Some(wire::formerr_header(buf)),
        Err(ParseError::TooShort | ParseError::NotAQuery) => return None,
    };
    // Copy the small parts we need before the buffer is rewritten.
    let mut qname = [0u8; crate::name::MAX_NAME];
    let qname_len = query.qname.len();
    qname[..qname_len].copy_from_slice(query.qname);
    let qname = &qname[..qname_len];
    let qtype = query.qtype;
    let (opcode, qclass, meta) = (query.opcode, query.qclass, query.meta());

    if opcode != 0 {
        return Some(wire::error_response(buf, &meta, rcode::NOTIMP));
    }
    if qclass != CLASS_IN {
        return Some(wire::error_response(buf, &meta, rcode::REFUSED));
    }
    let Some(key) = ReversedKey::from_wire(qname) else {
        return Some(wire::error_response(buf, &meta, rcode::FORMERR));
    };
    let Ok(txn) = store.read_txn() else {
        return Some(wire::error_response(buf, &meta, rcode::SERVFAIL));
    };

    let limit = match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::EDNS_UDP)),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    };

    // Closest enclosing zone: longest suffix with a zone header.
    let Some(apex_labels) = (1..=key.labels())
        .rev()
        .find(|&n| store.zone_header(&txn, key.suffix(n)).is_some())
    else {
        // Not authoritative and no recursion yet (Onda 5).
        return Some(wire::error_response(buf, &meta, rcode::REFUSED));
    };

    let mut w = ResponseWriter::new(buf, &meta, limit);
    let ctx = Ctx {
        store,
        txn: &txn,
        key: &key,
        apex_labels,
    };

    // Delegation below the apex (RFC 1034 §4.3.2 step 3b). DS at the cut belongs to the parent.
    for n in apex_labels + 1..=key.labels() {
        if n == key.labels() && qtype == TYPE_DS {
            break;
        }
        if let Some(ns) = store.rrset(&txn, key.suffix(n), rtype::NS) {
            ctx.referral(&mut w, n, ns);
            return Some(w.finish());
        }
    }

    w.set_authoritative(true);
    let name = key.as_bytes();
    if qtype != TYPE_ANY {
        if let Some(set) = store.rrset(&txn, name, qtype) {
            push_set(&mut w, Section::Answer, Owner::Question(0), qtype, set);
            return Some(w.finish());
        }
        if qtype != rtype::CNAME {
            if let Some(set) = store.rrset(&txn, name, rtype::CNAME) {
                push_set(
                    &mut w,
                    Section::Answer,
                    Owner::Question(0),
                    rtype::CNAME,
                    set,
                );
                return Some(w.finish());
            }
        }
    }

    // Negative answer with the zone SOA (RFC 2308). shortcut: no wildcard synthesis yet (Onda 10).
    if !store.name_exists(&txn, name) {
        w.set_rcode(rcode::NXDOMAIN);
    }
    ctx.soa(&mut w);
    Some(w.finish())
}

struct Ctx<'a, 't> {
    store: &'a Store,
    txn: &'a RoTxn<'t>,
    key: &'a ReversedKey,
    apex_labels: usize,
}

impl Ctx<'_, '_> {
    fn soa(&self, w: &mut ResponseWriter<'_>) {
        if let Some(header) = self
            .store
            .zone_header(self.txn, self.key.suffix(self.apex_labels))
        {
            w.push(
                Section::Authority,
                Owner::Question(self.key.wire_offset(self.apex_labels)),
                rtype::SOA,
                header.negative_ttl.to_native(),
                header.soa.as_slice(),
            );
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
            if !target_key
                .as_bytes()
                .starts_with(self.key.suffix(self.apex_labels))
            {
                continue;
            }
            for glue_type in [rtype::A, rtype::AAAA] {
                if let Some(glue) = self.store.rrset(self.txn, target_key.as_bytes(), glue_type) {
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
