//! RFC 2136 UPDATE (docs/16 A3): checked on the node (zone, TSIG grant, scope, rate) and forwarded to
//! the Control Plane, which applies it; the change comes back as a normal delta. Nothing is written
//! locally. hickory-proto decodes and signs: UPDATE is off the query hot path (ADR-009).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::tsig::TsigError;
use hickory_proto::rr::{RecordType, TSigResponseContext};
use magic_dns_core::name::reversed_key_from_text;
use magic_dns_core::store::{DEFAULT_VIEW, Store, TsigData, ZoneKind};
use magic_dns_proto::v1::ForwardUpdateRequest;

use crate::stats::STATS;
use convert::{lower, op, prerequisites};

mod convert;
use crate::xfr::{append_record, now_secs, signer};

/// Prerequisites + updates + additional records of one UPDATE.
const MAX_RRS: usize = 1000;
const RATE_PER_KEY: u32 = 20;
const FORWARD_DEADLINE: Duration = Duration::from_secs(5);
const DEFAULT_TYPES: [&str; 6] = ["A", "AAAA", "CNAME", "PTR", "TXT", "SRV"];

/// UPDATEs per key in the current second (only verified grant keys get an entry: bounded).
static RATE: LazyLock<Mutex<HashMap<String, (u64, u32)>>> = LazyLock::new(Mutex::default);

/// What the node does with an UPDATE.
pub enum Checked {
    /// Answered here (refused, malformed…): response length in `buf`, `None` = drop.
    Answer(Option<usize>),
    /// Verified: forward it and answer with the Control Plane's RCODE.
    Forward(Box<Prepared>),
}

/// A verified UPDATE waiting for the Control Plane.
pub struct Prepared {
    request: ForwardUpdateRequest,
    reply: Reply,
    zone: String,
    peer: SocketAddr,
}

/// The answer's frame: id, the zone section and the TSIG context of the request's key.
struct Reply {
    id: u16,
    zone: Query,
    tsig: Option<(hickory_proto::rr::TSigner, Vec<u8>)>,
}

impl Reply {
    fn encode(&self, code: ResponseCode, error: Option<TsigError>) -> Option<Vec<u8>> {
        let mut m = Message::new(self.id, MessageType::Response, OpCode::Update);
        m.metadata.response_code = code;
        m.add_query(self.zone.clone());
        let mut bytes = m.to_vec().ok()?;
        if let Some((signer, mac)) = &self.tsig {
            let ctx =
                TSigResponseContext::new(self.id, now_secs(), signer.clone(), mac.clone(), error);
            let record = ctx.sign(&bytes).ok()?;
            append_record(&mut bytes, &record).ok()?;
        }
        Some(bytes)
    }
}

impl Prepared {
    /// Forwards to the Control Plane (5 s) and returns the signed answer; unreachable → SERVFAIL.
    pub async fn forward(self) -> Option<Vec<u8>> {
        let started = Instant::now();
        let zone_id = self.request.zone_id.clone();
        let outcome =
            tokio::time::timeout(FORWARD_DEADLINE, crate::sync::forward_update(self.request)).await;
        let (code, serial) = match outcome {
            Ok(Ok(r)) => (rcode(&r.rcode), u32::try_from(r.serial).unwrap_or(0)),
            Ok(Err(e)) => {
                tracing::warn!(zone = %self.zone, %zone_id, error = %e, "UPDATE not forwarded");
                (ResponseCode::ServFail, 0)
            }
            Err(_) => {
                tracing::warn!(zone = %self.zone, %zone_id, "UPDATE forward timed out");
                (ResponseCode::ServFail, 0)
            }
        };
        if code == ResponseCode::NoError {
            STATS.update_accepted();
        }
        crate::logs::xfr_event(
            &self.zone,
            "update",
            &self.peer.to_string(),
            0,
            serial,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            if code == ResponseCode::NoError {
                "ok"
            } else {
                "failed"
            },
        );
        self.reply.encode(code, None)
    }
}

fn rcode(text: &str) -> ResponseCode {
    match text {
        "NOERROR" => ResponseCode::NoError,
        "NXDOMAIN" => ResponseCode::NXDomain,
        "YXDOMAIN" => ResponseCode::YXDomain,
        "YXRRSET" => ResponseCode::YXRRSet,
        "NXRRSET" => ResponseCode::NXRRSet,
        "NOTAUTH" => ResponseCode::NotAuth,
        "NOTZONE" => ResponseCode::NotZone,
        "REFUSED" => ResponseCode::Refused,
        _ => ResponseCode::ServFail,
    }
}

/// Header-only answer (the message did not decode, or the transport does not take UPDATE).
fn header_only(buf: &mut [u8], len: usize, code: u8) -> Option<usize> {
    if len < 12 {
        return None;
    }
    buf[2] = 0x80 | (5 << 3);
    buf[3] = code;
    buf[4..12].fill(0);
    Some(12)
}

fn write(buf: &mut [u8], bytes: Option<Vec<u8>>) -> Checked {
    Checked::Answer(bytes.and_then(|b| {
        buf.get_mut(..b.len())?.copy_from_slice(&b);
        Some(b.len())
    }))
}

fn below(name: &str, suffix: &str) -> bool {
    name == suffix || name.ends_with(&format!(".{suffix}")) || suffix == "."
}

/// Checks an UPDATE in the order of docs/16 A3 (the `[acl]` check ran before). `stream`: UDP, TCP or
/// `DoT` (`DoH`/DoQ answer NOTIMP). `view`/`inherit` as for queries, but an isolated view never
/// reaches `default`.
#[allow(clippy::too_many_lines)] // the checks, in their documented order
pub fn check(
    store: &Store,
    buf: &mut [u8],
    len: usize,
    stream: bool,
    peer: SocketAddr,
    view: u16,
    inherit: bool,
) -> Checked {
    if !stream {
        return Checked::Answer(header_only(buf, len, 4)); // NOTIMP
    }
    let raw = &buf[..len];
    let Ok(request) = Message::from_vec(raw) else {
        return Checked::Answer(header_only(buf, len, 1)); // FORMERR
    };
    let mut reply = Reply {
        id: request.metadata.id,
        zone: request.queries.first().cloned().unwrap_or_default(),
        tsig: None,
    };
    let rrs = request.answers.len() + request.authorities.len() + request.additionals.len();
    if rrs > MAX_RRS || request.queries.len() != 1 || reply.zone.query_type() != RecordType::SOA {
        return write(buf, reply.encode(ResponseCode::FormErr, None));
    }
    let zone = lower(reply.zone.name());
    let apex = reversed_key_from_text(&zone);
    let found = store.read_txn().ok().and_then(|txn| {
        let header = store.zone_header_in(&txn, view, &apex).or_else(|| {
            (inherit && view != DEFAULT_VIEW)
                .then(|| store.zone_header_in(&txn, DEFAULT_VIEW, &apex))
                .flatten()
        })?;
        let grants: Vec<(TsigData, Vec<String>, String)> = header
            .update
            .iter()
            .map(|g| {
                (
                    TsigData {
                        name: g.key.name.to_string(),
                        algorithm: g.key.algorithm.to_string(),
                        secret: g.key.secret.to_vec(),
                    },
                    g.types.iter().map(|t| t.to_ascii_uppercase()).collect(),
                    g.name_suffix.to_ascii_lowercase(),
                )
            })
            .collect();
        Some((
            ZoneKind::from_u8(header.kind),
            header.zone_id.to_string(),
            grants,
        ))
    });
    let refuse = |code: ResponseCode, why: &str| {
        tracing::info!(%peer, zone, why, "UPDATE refused");
        crate::logs::xfr_event(&zone, "update", &peer.to_string(), 0, 0, 0, "refused");
        code
    };
    let Some((kind, zone_id, grants)) = found else {
        let code = refuse(ResponseCode::NotAuth, "zone not served here");
        return write(buf, reply.encode(code, None));
    };
    if kind != ZoneKind::Native {
        let code = refuse(ResponseCode::Refused, "not a native zone");
        return write(buf, reply.encode(code, None));
    }
    let Some(tsig) = request.signature() else {
        let code = refuse(ResponseCode::Refused, "no TSIG");
        return write(buf, reply.encode(code, None));
    };
    let key_name = lower(&tsig.name);
    let Some((key, types, suffix)) = grants.iter().find(|(k, _, _)| {
        k.name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(key_name.trim_end_matches('.'))
    }) else {
        let code = refuse(ResponseCode::NotAuth, "BADKEY");
        let mut bytes = reply.encode(code, None);
        if let Some(b) = &mut bytes {
            let ctx = TSigResponseContext::unknown_key(reply.id, now_secs(), tsig.name.clone());
            if let Some(r) = ctx.sign(b).ok() {
                let _ = append_record(b, &r);
            }
        }
        return write(buf, bytes);
    };
    let Ok(signer) = signer(key) else {
        return write(buf, reply.encode(ResponseCode::ServFail, None));
    };
    let mac = match signer.verify_message_byte(raw, None, true) {
        Ok((mac, _, range)) if range.contains(&now_secs()) => mac,
        Ok((mac, _, _)) => {
            let code = refuse(ResponseCode::NotAuth, "BADTIME");
            reply.tsig = Some((signer, mac));
            return write(buf, reply.encode(code, Some(TsigError::BadTime)));
        }
        Err(_) => {
            let code = refuse(ResponseCode::NotAuth, "BADSIG");
            let mut bytes = reply.encode(code, None);
            if let Some(b) = &mut bytes {
                let ctx = TSigResponseContext::bad_signature(reply.id, now_secs(), signer);
                if let Some(r) = ctx.sign(b).ok() {
                    let _ = append_record(b, &r);
                }
            }
            return write(buf, bytes);
        }
    };
    reply.tsig = Some((signer, mac));

    // Scope: everything inside the zone; updates inside the grant's names and types.
    let suffix = if suffix.is_empty() {
        zone.clone()
    } else {
        suffix.clone()
    };
    let allowed = |t: RecordType| {
        let t = t.to_string();
        if types.is_empty() {
            DEFAULT_TYPES.contains(&t.as_str())
        } else {
            types.contains(&t)
        }
    };
    let mut code = None;
    for r in request.answers.iter().chain(&request.authorities) {
        if !below(&lower(&r.name), &zone) {
            code = Some(refuse(ResponseCode::NotZone, "name outside the zone"));
            break;
        }
    }
    for r in &request.authorities {
        if code.is_some() {
            break;
        }
        if !below(&lower(&r.name), &suffix) || !allowed(r.record_type()) {
            code = Some(refuse(ResponseCode::Refused, "outside the grant"));
        }
    }
    let code = code.or_else(|| {
        let ok = RATE.lock().is_ok_and(|mut m| {
            let now = now_secs();
            let e = m.entry(key.name.clone()).or_insert((now, 0));
            if e.0 != now {
                *e = (now, 0);
            }
            e.1 += 1;
            e.1 <= RATE_PER_KEY
        });
        (!ok).then(|| refuse(ResponseCode::Refused, "rate limit"))
    });
    if let Some(code) = code {
        return write(buf, reply.encode(code, None));
    }
    let (Some(prerequisites), Some(ops)) = (
        prerequisites(&request.answers),
        request
            .authorities
            .iter()
            .map(op)
            .collect::<Option<Vec<_>>>(),
    ) else {
        return write(buf, reply.encode(ResponseCode::FormErr, None));
    };
    let ip = peer.ip().to_canonical();
    Checked::Forward(Box::new(Prepared {
        request: ForwardUpdateRequest {
            // shortcut: node_id is left to `sync::forward_update` (it holds the node identity).
            node_id: String::new(),
            zone_id,
            key_name,
            client_ip: match ip {
                std::net::IpAddr::V4(a) => a.octets().to_vec(),
                std::net::IpAddr::V6(a) => a.octets().to_vec(),
            },
            prerequisites,
            ops,
        },
        reply,
        zone,
        peer,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{DNSClass, RData, Record};
    use hickory_proto::rr::{Name, TSigner};
    use magic_dns_core::store::{RecordData, TransferData, UpdateGrantData, ZoneData};
    use magic_dns_proto::v1::{update_op::Kind as OpKind, update_prerequisite::Kind as PrereqKind};
    use std::sync::Arc;

    fn key(name: &str, secret: u8) -> TsigData {
        TsigData {
            name: name.into(),
            algorithm: "hmac-sha256".into(),
            secret: vec![secret; 32],
        }
    }

    fn store() -> (tempfile::TempDir, Arc<Store>) {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(Store::open(dir.path(), 16 << 20).expect("store"));
        store
            .replace_zone(&ZoneData {
                zone_id: "U".into(),
                name: "dyn.test.".into(),
                serial: 1,
                records: vec![RecordData {
                    name: "dyn.test.".into(),
                    rtype: "NS".into(),
                    content: "ns.dyn.test.".into(),
                    ttl: 60,
                    priority: None,
                }],
                transfer: TransferData {
                    update: vec![UpdateGrantData {
                        key: key("ddns.", 1),
                        types: Vec::new(),
                        name_suffix: "hosts.dyn.test.".into(),
                    }],
                    ..TransferData::default()
                },
                ..ZoneData::default()
            })
            .expect("zone");
        (dir, store)
    }

    /// An UPDATE of `dyn.test.`: prerequisite "name not in use", add `rtype` at `name`.
    fn update(name: &str, rtype: RecordType, tsig: Option<&TsigData>) -> Vec<u8> {
        let mut m = Message::new(77, MessageType::Query, OpCode::Update);
        let zone = Name::from_ascii("dyn.test.").expect("zone");
        m.add_query(Query::query(zone.clone(), RecordType::SOA));
        let owner = Name::from_ascii(name).expect("name");
        let mut pre = Record::update0(owner.clone(), 0, RecordType::ANY);
        pre.dns_class = DNSClass::NONE;
        m.answers.push(pre);
        let data = if rtype == RecordType::A {
            RData::A(A::new(192, 0, 2, 1))
        } else {
            RData::SOA(SOA::new(zone.clone(), zone, 1, 1, 1, 1, 1))
        };
        m.authorities.push(Record::from_rdata(owner, 300, data));
        let mut bytes = m.to_vec().expect("encode");
        if let Some(k) = tsig {
            let s: TSigner = signer(k).expect("signer");
            let (r, _) = s.sign_message(&m, now_secs()).expect("sign");
            append_record(&mut bytes, &r).expect("tsig");
        }
        bytes
    }

    fn run(store: &Store, query: &[u8]) -> Result<Box<Prepared>, ResponseCode> {
        let mut buf = vec![0u8; 4096];
        buf[..query.len()].copy_from_slice(query);
        let peer = SocketAddr::from(([192, 0, 2, 9], 5353));
        match check(store, &mut buf, query.len(), true, peer, 0, true) {
            Checked::Forward(p) => Ok(p),
            Checked::Answer(n) => Err(Message::from_vec(&buf[..n.expect("answer")])
                .expect("decode")
                .metadata
                .response_code),
        }
    }

    /// docs/16 A3 (2)–(4): the checks in order, the converted request, and SERVFAIL while the
    /// gateway is not there (the `forward_update` stub fails).
    #[tokio::test]
    async fn updates_are_checked_then_forwarded() {
        let (_d, store) = store();
        let good = key("ddns.", 1);
        let n = "a.hosts.dyn.test.";
        assert_eq!(
            run(&store, &update(n, RecordType::A, None)).err(),
            Some(ResponseCode::Refused),
            "no TSIG"
        );
        let other = key("other.", 1);
        assert_eq!(
            run(&store, &update(n, RecordType::A, Some(&other))).err(),
            Some(ResponseCode::NotAuth),
            "BADKEY"
        );
        let forged = key("ddns.", 2);
        assert_eq!(
            run(&store, &update(n, RecordType::A, Some(&forged))).err(),
            Some(ResponseCode::NotAuth),
            "BADSIG"
        );
        assert_eq!(
            run(&store, &update(n, RecordType::SOA, Some(&good))).err(),
            Some(ResponseCode::Refused),
            "type outside the grant"
        );
        assert_eq!(
            run(&store, &update("b.dyn.test.", RecordType::A, Some(&good))).err(),
            Some(ResponseCode::Refused),
            "name outside name_suffix"
        );
        assert_eq!(
            run(&store, &update("x.other.test.", RecordType::A, Some(&good))).err(),
            Some(ResponseCode::NotZone)
        );

        let prepared = run(&store, &update(n, RecordType::A, Some(&good)))
            .ok()
            .expect("verified");
        let r = &prepared.request;
        assert_eq!((r.zone_id.as_str(), r.key_name.as_str()), ("U", "ddns."));
        assert_eq!(r.client_ip, [192, 0, 2, 9]);
        assert_eq!(r.prerequisites[0].kind, PrereqKind::NameNotInUse as i32);
        assert_eq!(r.ops[0].kind, OpKind::Add as i32);
        let rec = r.ops[0].record.as_ref().expect("record");
        assert_eq!(
            (rec.name.as_str(), rec.r#type.as_str(), rec.content.as_str()),
            (n, "A", "192.0.2.1")
        );

        let answer = prepared.forward().await.expect("answer");
        let m = Message::from_vec(&answer).expect("decode");
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        assert!(m.signature().is_some(), "signed with the request's key");
    }
}
