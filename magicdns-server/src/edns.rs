//! EDNS options and small synthesized answers (docs/16 A13/A14/A15), all in place on the hot path
//! (fixed-size state on the stack, no allocation):
//!
//! - query side: [`scan`] reads the client's OPT options before the buffer is overwritten;
//! - response side: [`finish`] appends NSID (RFC 5001), DNS Cookies (RFC 7873/9018), Extended DNS
//!   Errors (RFC 8914), edns-tcp-keepalive (RFC 7828) and Padding (RFC 7830/8467);
//! - [`synthesize`]: `version.bind`/`hostname.bind`/`id.server` CH TXT and DDR (`_dns.resolver.arpa`
//!   SVCB, RFC 9462); [`refuse_any`]: ANY → HINFO "RFC8482";
//! - [`ClientSlot`]: concurrent recursive resolutions per client IP.

use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use magic_dns_core::wire::{self, Owner, Section};

use crate::telemetry::Protocol;
use crate::tuning::Tuned;

const OPT_NSID: u16 = 3;
const OPT_COOKIE: u16 = 10;
const OPT_KEEPALIVE: u16 = 11;
const OPT_PADDING: u16 = 12;
pub const OPT_EDE: u16 = 15;
/// RFC 8467 §4.1: responses padded to a multiple of 468 bytes.
const PAD_BLOCK: usize = 468;
/// RFC 9018 §4.3: a server cookie is accepted up to 1 hour old and 5 minutes in the future.
const COOKIE_MAX_AGE: u32 = 3600;
const COOKIE_MAX_SKEW: u32 = 300;
/// Extended RCODE 23 = BADCOOKIE: header RCODE 7, OPT upper bits 1.
const BADCOOKIE_LOW: u8 = 7;
const BADCOOKIE_HIGH: u8 = 1;
const TYPE_TXT: u16 = 16;
const TYPE_HINFO: u16 = 13;
const TYPE_SVCB: u16 = 64;
const TYPE_ANY: u16 = 255;
const CLASS_CH: u16 = 3;
/// RFC 8482 §4.2 suggests a long TTL for the synthesized HINFO.
const HINFO_TTL: u32 = 3789;
const DDR_TTL: u32 = 300;
/// Plain TCP idle timeout (RFC 7766 §6.2.3), announced in edns-tcp-keepalive.
pub const TCP_IDLE_SECS: u16 = 10;

/// The client's EDNS options that shape our response.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // one flag per EDNS option
pub struct Request {
    /// The parsed query (`None` = unparsable: nothing below applies).
    pub meta: Option<wire::QueryMeta>,
    pub qtype: u16,
    pub qclass: u16,
    pub present: bool,
    pub udp_size: u16,
    nsid: bool,
    padding: bool,
    keepalive: bool,
    /// Client cookie (8 bytes) followed by the server cookie (8–32), as sent.
    cookie: [u8; 40],
    cookie_len: u8,
    /// A COOKIE option with an invalid length (FORMERR, RFC 7873 §5.2.2).
    cookie_malformed: bool,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            meta: None,
            qtype: 0,
            qclass: 0,
            present: false,
            udp_size: 512,
            nsid: false,
            padding: false,
            keepalive: false,
            cookie: [0; 40],
            cookie_len: 0,
            cookie_malformed: false,
        }
    }
}

fn u16_at(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]))
}

/// Reads the OPT options of a query (the OPT record right after the question).
#[must_use]
pub fn scan(query: &[u8]) -> Request {
    let mut req = Request::default();
    let Ok(q) = wire::parse_query(query) else {
        return req;
    };
    (req.meta, req.qtype, req.qclass) = (Some(q.meta()), q.qtype, q.qclass);
    let Some(edns) = q.edns else {
        return req;
    };
    req.present = true;
    req.udp_size = edns.udp_size;
    let opt = q.question_end;
    let Some(rdlen) = u16_at(query, opt + 9) else {
        return req;
    };
    let (mut pos, end) = (opt + 11, opt + 11 + usize::from(rdlen));
    while pos + 4 <= end {
        let (Some(code), Some(len)) = (u16_at(query, pos), u16_at(query, pos + 2)) else {
            break;
        };
        let (data, len) = (pos + 4, usize::from(len));
        let Some(value) = query.get(data..data + len) else {
            break;
        };
        match code {
            OPT_NSID => req.nsid = true,
            OPT_PADDING => req.padding = true,
            OPT_KEEPALIVE => req.keepalive = true,
            OPT_COOKIE if len == 8 || (16..=40).contains(&len) => {
                req.cookie[..len].copy_from_slice(value);
                req.cookie_len = u8::try_from(len).unwrap_or(0);
            }
            OPT_COOKIE => req.cookie_malformed = true,
            _ => {}
        }
        pos = data + len;
    }
    req
}

static COOKIE_SECRET: LazyLock<std::collections::hash_map::RandomState> =
    LazyLock::new(std::collections::hash_map::RandomState::new);

fn unix_now() -> u32 {
    u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            & 0xFFFF_FFFF,
    )
    .unwrap_or(0)
}

/// RFC 9018 §4 layout (version 1, reserved, timestamp, 64-bit hash); the hash is a keyed `SipHash`
/// with a per-process secret (cookies are only checked by the node that issued them).
fn server_cookie(client: &[u8], ip: IpAddr, timestamp: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 1;
    out[4..8].copy_from_slice(&timestamp.to_be_bytes());
    let mut h = COOKIE_SECRET.build_hasher();
    h.write(client);
    h.write(&out[..8]);
    match ip.to_canonical() {
        IpAddr::V4(a) => h.write(&a.octets()),
        IpAddr::V6(a) => h.write(&a.octets()),
    }
    out[8..].copy_from_slice(&h.finish().to_be_bytes());
    out
}

fn valid_server_cookie(req: &Request, ip: IpAddr) -> bool {
    if req.cookie_len != 24 {
        return false;
    }
    let (client, server) = req.cookie[..24].split_at(8);
    let timestamp = u32::from_be_bytes([server[4], server[5], server[6], server[7]]);
    let now = unix_now();
    let fresh = timestamp <= now.saturating_add(COOKIE_MAX_SKEW)
        && now.saturating_sub(timestamp) <= COOKIE_MAX_AGE;
    fresh && server_cookie(client, ip, timestamp) == server
}

/// Cookie checks before the query is answered: FORMERR for a malformed COOKIE option, BADCOOKIE
/// over UDP for a server cookie we did not issue (or too old). `None` = answer normally (a client
/// without a cookie is never refused).
pub fn precheck(
    req: &Request,
    tuned: &Tuned,
    buf: &mut [u8],
    len: usize,
    ip: IpAddr,
    udp: bool,
) -> Option<usize> {
    if !tuned.cookies || !req.present {
        return None;
    }
    let meta = wire::parse_query(&buf[..len]).ok()?.meta();
    if req.cookie_malformed {
        return Some(wire::error_response(buf, &meta, wire::rcode::FORMERR));
    }
    if !udp || req.cookie_len <= 8 || valid_server_cookie(req, ip) {
        return None;
    }
    let mut w = wire::ResponseWriter::new(buf, &meta, usize::MAX);
    w.set_rcode(BADCOOKIE_LOW);
    w.set_extended_rcode(BADCOOKIE_HIGH);
    Some(w.finish())
}

/// Appends the response options for `req` to the OPT record ending `buf[..len]` (in place, within
/// the client's limit). `ede` = an Extended DNS Error decided by the server (block, …).
#[must_use]
pub fn finish(
    req: &Request,
    tuned: &Tuned,
    buf: &mut [u8],
    len: usize,
    ip: IpAddr,
    protocol: Protocol,
    ede: Option<u16>,
) -> usize {
    if !req.present {
        return len;
    }
    let Some(opt) = wire::trailing_opt(&buf[..len]) else {
        return len;
    };
    let limit = match protocol {
        Protocol::Udp => usize::from(req.udp_size.min(wire::udp_payload()).max(512)),
        _ => buf.len().min(usize::from(u16::MAX)),
    };
    let mut len = len;
    let push = |buf: &mut [u8], len: &mut usize, code: u16, data: &[u8]| {
        if let Some(n) = wire::push_option_at(buf, *len, opt, limit, code, data) {
            *len = n;
        }
    };
    if let (true, Some(nsid)) = (req.nsid, &tuned.nsid) {
        push(buf, &mut len, OPT_NSID, nsid);
    }
    if tuned.cookies && req.cookie_len >= 8 {
        let mut cookie = [0u8; 24];
        cookie[..8].copy_from_slice(&req.cookie[..8]);
        cookie[8..].copy_from_slice(&server_cookie(&req.cookie[..8], ip, unix_now()));
        push(buf, &mut len, OPT_COOKIE, &cookie);
    }
    if let (true, Some(code)) = (tuned.extended_errors, ede) {
        push(buf, &mut len, OPT_EDE, &code.to_be_bytes());
    }
    if req.keepalive {
        let idle = match protocol {
            Protocol::Tcp => Some(TCP_IDLE_SECS),
            Protocol::Dot => Some(u16::try_from(tuned.dot_idle.as_secs()).unwrap_or(u16::MAX)),
            _ => None,
        };
        if let Some(secs) = idle {
            push(
                buf,
                &mut len,
                OPT_KEEPALIVE,
                &secs.saturating_mul(10).to_be_bytes(),
            ); // units of 100 ms
        }
    }
    let encrypted = matches!(protocol, Protocol::Dot | Protocol::Doh | Protocol::Doq);
    if encrypted && req.padding && tuned.edns_padding {
        let padded = (len + 4).div_ceil(PAD_BLOCK) * PAD_BLOCK;
        let zeros = [0u8; PAD_BLOCK];
        if let Some(fill) = zeros.get(..padded - len - 4) {
            push(buf, &mut len, OPT_PADDING, fill);
        }
    }
    len
}

/// The first Extended DNS Error code of a response, if any (slow path / telemetry).
#[must_use]
pub fn ede_of(msg: &[u8]) -> Option<u16> {
    let opt = wire::trailing_opt(msg)?;
    let end = opt + 11 + usize::from(u16_at(msg, opt + 9)?);
    let mut pos = opt + 11;
    while pos + 4 <= end {
        let (code, len) = (u16_at(msg, pos)?, usize::from(u16_at(msg, pos + 2)?));
        if code == OPT_EDE && len >= 2 {
            return u16_at(msg, pos + 4);
        }
        pos += 4 + len;
    }
    None
}

/// Answers the CH TXT server-identity names and DDR; `None` = not ours (the query goes on).
pub fn synthesize(tuned: &Tuned, buf: &mut [u8], len: usize, recursion: bool) -> Option<usize> {
    let q = wire::parse_query(&buf[..len]).ok()?;
    let (qtype, qclass, meta) = (q.qtype, q.qclass, q.meta());
    if q.opcode != 0 {
        return None;
    }
    if qclass == CLASS_CH && qtype == TYPE_TXT {
        if tuned.hide_version {
            return None; // the authoritative path answers REFUSED for class CH
        }
        let text = match ascii_name(q.qname).as_deref() {
            Some("version.bind" | "version.server") => {
                concat!("MagicDNS ", env!("CARGO_PKG_VERSION")).to_owned()
            }
            Some("hostname.bind" | "id.server") => crate::tuning::node_name().to_owned(),
            _ => return None,
        };
        let mut rdata = [0u8; 256];
        let n = text.len().min(255);
        rdata[0] = u8::try_from(n).unwrap_or(0);
        rdata[1..=n].copy_from_slice(&text.as_bytes()[..n]);
        let mut w = wire::ResponseWriter::new(buf, &meta, 512);
        w.set_authoritative(true);
        w.push(
            Section::Answer,
            Owner::Question(0),
            TYPE_TXT,
            0,
            &rdata[..=n],
        );
        let out = w.finish();
        // The writer emits class IN; this record is CH (RFC 4892 §2).
        buf[meta.question_end + 4..meta.question_end + 6].copy_from_slice(&CLASS_CH.to_be_bytes());
        return Some(out);
    }
    if qtype == TYPE_SVCB
        && recursion
        && !tuned.ddr.is_empty()
        && q.qname
            .eq_ignore_ascii_case(b"\x04_dns\x08resolver\x04arpa\x00")
    {
        let limit = if q.edns.is_some() {
            usize::from(q.edns.map_or(512, |e| e.udp_size))
        } else {
            512
        };
        let mut w = wire::ResponseWriter::new(buf, &meta, limit.max(512));
        w.set_recursion_available(true);
        w.set_authoritative(true); // resolver.arpa is a special-use name answered locally
        for rdata in &tuned.ddr {
            w.push(
                Section::Answer,
                Owner::Question(0),
                TYPE_SVCB,
                DDR_TTL,
                rdata,
            );
        }
        return Some(w.finish());
    }
    None
}

/// Lowercase dotted form of a short wire name (no allocation beyond the small result; slow cases
/// only: CH queries).
fn ascii_name(wire: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut pos = 0;
    while let Some(&len) = wire.get(pos) {
        if len == 0 {
            return Some(out);
        }
        if !out.is_empty() {
            out.push('.');
        }
        let label = wire.get(pos + 1..pos + 1 + usize::from(len))?;
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + usize::from(len);
    }
    None
}

/// RFC 8482 §4.2: a positive authoritative ANY answer becomes one synthesized HINFO "RFC8482" "".
/// `meta` and `qtype` come from the query (the buffer already holds the response).
pub fn refuse_any(
    buf: &mut [u8],
    out: usize,
    meta: &wire::QueryMeta,
    qtype: u16,
    limit: usize,
) -> usize {
    let positive = out >= 12
        && buf[3].trailing_zeros() >= 4 // NOERROR
        && buf[2] & 0x04 != 0
        && u16::from_be_bytes([buf[6], buf[7]]) > 0;
    if qtype != TYPE_ANY || !positive {
        return out;
    }
    let ra = buf[3] & 0x80 != 0;
    let mut w = wire::ResponseWriter::new(buf, meta, limit);
    w.set_authoritative(true);
    w.set_recursion_available(ra);
    w.push(
        Section::Answer,
        Owner::Question(0),
        TYPE_HINFO,
        HINFO_TTL,
        b"\x07RFC8482\x00",
    );
    w.finish()
}

const INFLIGHT_SLOTS: usize = 4096;

static INFLIGHT: LazyLock<(std::collections::hash_map::RandomState, Box<[AtomicU32]>)> =
    LazyLock::new(|| {
        (
            std::collections::hash_map::RandomState::new(),
            (0..INFLIGHT_SLOTS).map(|_| AtomicU32::new(0)).collect(),
        )
    });

/// One recursive resolution in flight for a client IP (`[recursion] max_inflight_per_client`).
/// A hashed table of counters: a collision can only refuse a little early.
#[derive(Debug)]
pub struct ClientSlot(Option<usize>);

impl ClientSlot {
    /// `None` = the client already has `max` resolutions running (0 = unlimited).
    #[must_use]
    pub fn acquire(ip: IpAddr, max: u32) -> Option<Self> {
        if max == 0 {
            return Some(Self(None));
        }
        let (hasher, slots) = &*INFLIGHT;
        let index =
            usize::try_from(hasher.hash_one(ip.to_canonical())).unwrap_or(0) % INFLIGHT_SLOTS;
        if slots[index].fetch_add(1, Relaxed) >= max {
            slots[index].fetch_sub(1, Relaxed);
            return None;
        }
        Some(Self(Some(index)))
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        if let Some(i) = self.0 {
            INFLIGHT.1[i].fetch_sub(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    use hickory_proto::rr::{DNSClass, Name, RecordType};

    fn query(name: &str, qtype: RecordType, options: &[(u16, &[u8])]) -> Vec<u8> {
        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii(name).expect("name"), qtype));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        for (code, data) in options {
            edns.options_mut()
                .insert(EdnsOption::Unknown(*code, data.to_vec()));
        }
        q.set_edns(edns);
        q.to_vec().expect("encode")
    }

    fn tuned() -> Tuned {
        Tuned {
            cookies: true,
            extended_errors: true,
            edns_padding: true,
            nsid: Some(b"ns1".to_vec().into_boxed_slice()),
            ..Tuned::default()
        }
    }

    fn respond(q: &[u8], protocol: Protocol, ede: Option<u16>) -> Message {
        let mut buf = vec![0u8; 4096];
        buf[..q.len()].copy_from_slice(q);
        let req = scan(q);
        let meta = wire::parse_query(q).expect("query").meta();
        let len = wire::error_response(&mut buf, &meta, wire::rcode::NOERROR);
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let len = finish(&req, &tuned(), &mut buf, len, ip, protocol, ede);
        assert_eq!(ede_of(&buf[..len]), ede.filter(|_| true));
        Message::from_vec(&buf[..len]).expect("decode")
    }

    fn option(m: &Message, code: u16) -> Option<Vec<u8>> {
        match m.edns.as_ref()?.option(EdnsCode::from(code))? {
            EdnsOption::Unknown(_, data) => Some(data.clone()),
            other => Some(other.try_into().map(|v: Vec<u8>| v).unwrap_or_default()),
        }
    }

    #[test]
    fn nsid_ede_and_padding() {
        let q = query(
            "a.example.",
            RecordType::A,
            &[(OPT_NSID, &[]), (OPT_PADDING, &[])],
        );
        let m = respond(&q, Protocol::Dot, Some(17));
        assert_eq!(option(&m, OPT_NSID).as_deref(), Some(&b"ns1"[..]));
        assert_eq!(option(&m, OPT_EDE).as_deref(), Some(&[0, 17][..]));
        assert_eq!(
            m.to_vec().expect("encode").len() % PAD_BLOCK,
            0,
            "padded to 468"
        );
        // Plain UDP is never padded; no NSID unless asked.
        let q = query("a.example.", RecordType::A, &[(OPT_PADDING, &[])]);
        let m = respond(&q, Protocol::Udp, None);
        assert!(option(&m, OPT_PADDING).is_none() && option(&m, OPT_NSID).is_none());
    }

    #[test]
    fn cookies_round_trip_and_badcookie() {
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        let client = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let q = query("a.example.", RecordType::A, &[(OPT_COOKIE, &client)]);
        let m = respond(&q, Protocol::Udp, None);
        let cookie = option(&m, OPT_COOKIE).expect("cookie");
        assert_eq!((cookie.len(), &cookie[..8]), (24, &client[..]));
        // Second query with our server cookie: accepted.
        let q2 = query("a.example.", RecordType::A, &[(OPT_COOKIE, &cookie)]);
        let mut buf = q2.clone();
        assert!(precheck(&scan(&q2), &tuned(), &mut buf, q2.len(), ip, true).is_none());
        // Forged server cookie over UDP: BADCOOKIE; over TCP it is just ignored.
        let mut forged = cookie.clone();
        forged[20] ^= 0xFF;
        let q3 = query("a.example.", RecordType::A, &[(OPT_COOKIE, &forged)]);
        let mut buf = vec![0u8; 512];
        buf[..q3.len()].copy_from_slice(&q3);
        let n = precheck(&scan(&q3), &tuned(), &mut buf, q3.len(), ip, true).expect("badcookie");
        let m = Message::from_vec(&buf[..n]).expect("decode");
        assert_eq!(m.metadata.response_code, ResponseCode::BADCOOKIE);
        let mut buf = q3.clone();
        assert!(precheck(&scan(&q3), &tuned(), &mut buf, q3.len(), ip, false).is_none());
        // Malformed length: FORMERR.
        let q4 = query("a.example.", RecordType::A, &[(OPT_COOKIE, &[1, 2, 3])]);
        let mut buf = q4.clone();
        let n = precheck(&scan(&q4), &tuned(), &mut buf, q4.len(), ip, true).expect("formerr");
        assert_eq!(buf[3] & 0x0F, wire::rcode::FORMERR);
        assert!(n >= 12);
    }

    #[test]
    fn any_becomes_hinfo_and_version_is_hidden() {
        let q = query("www.example.", RecordType::ANY, &[]);
        let meta = wire::parse_query(&q).expect("q").meta();
        let mut buf = vec![0u8; 512];
        buf[..q.len()].copy_from_slice(&q);
        let mut w = wire::ResponseWriter::new(&mut buf, &meta, 512);
        w.set_authoritative(true);
        w.push(Section::Answer, Owner::Question(0), 1, 60, &[192, 0, 2, 1]);
        w.push(Section::Answer, Owner::Question(0), 16, 60, b"\x01x");
        let out = w.finish();
        let n = refuse_any(&mut buf, out, &meta, TYPE_ANY, 512);
        let m = Message::from_vec(&buf[..n]).expect("decode");
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::HINFO);

        let mut q = Message::new(1, MessageType::Query, OpCode::Query);
        let mut question = Query::query(
            Name::from_ascii("version.bind.").expect("n"),
            RecordType::TXT,
        );
        question.set_query_class(DNSClass::CH);
        q.add_query(question);
        let q = q.to_vec().expect("encode");
        let mut buf = vec![0u8; 512];
        buf[..q.len()].copy_from_slice(&q);
        let open = Tuned::default();
        let n = synthesize(&open, &mut buf, q.len(), false).expect("version");
        let m = Message::from_vec(&buf[..n]).expect("decode");
        assert_eq!(m.answers[0].dns_class, DNSClass::CH);
        assert!(m.answers[0].data.to_string().contains("MagicDNS"));
        let hidden = Tuned {
            hide_version: true,
            ..Tuned::default()
        };
        buf[..q.len()].copy_from_slice(&q);
        assert!(synthesize(&hidden, &mut buf, q.len(), false).is_none());
    }

    #[test]
    fn client_slots() {
        let ip: IpAddr = "203.0.113.9".parse().expect("ip");
        let a = ClientSlot::acquire(ip, 2).expect("1");
        let b = ClientSlot::acquire(ip, 2).expect("2");
        assert!(ClientSlot::acquire(ip, 2).is_none(), "third refused");
        drop(a);
        assert!(ClientSlot::acquire(ip, 2).is_some());
        drop(b);
        assert!(ClientSlot::acquire(ip, 0).is_some(), "0 = unlimited");
    }
}
