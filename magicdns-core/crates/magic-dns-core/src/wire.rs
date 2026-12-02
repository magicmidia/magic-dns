//! Hot-path DNS wire handling (ADR-009): zero-copy query parsing and in-place response writing.
//! Only header, one question and the EDNS0 OPT record are understood here; everything else is
//! hickory-proto territory, off the hot path.

use crate::name::MAX_NAME;

pub const HEADER_LEN: usize = 12;
/// UDP payload limit without EDNS (RFC 1035 §4.2.1).
pub const CLASSIC_UDP: usize = 512;
/// UDP payload we advertise/accept with EDNS (DNS Flag Day 2020 recommendation).
pub const EDNS_UDP: u16 = 1232;
const TYPE_OPT: u16 = 41;
const OPT_RR_LEN: usize = 11;

/// UDP payload advertised in our OPT records and used as the UDP response ceiling (512–4096,
/// `[edns] udp_payload_size`). Set by the daemon from its runtime settings; relaxed atomics only.
static UDP_PAYLOAD: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(EDNS_UDP);

/// The UDP payload size in force (see [`set_udp_payload`]).
#[must_use]
pub fn udp_payload() -> u16 {
    UDP_PAYLOAD.load(std::sync::atomic::Ordering::Relaxed)
}

/// Sets the advertised UDP payload / UDP response ceiling, clamped to 512–4096.
pub fn set_udp_payload(size: u16) {
    UDP_PAYLOAD.store(size.clamp(512, 4096), std::sync::atomic::Ordering::Relaxed);
}

pub mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
    /// Extended RCODE 16 (RFC 6891 §6.1.3): upper 8 bits = 1, header RCODE = 0.
    pub const BADVERS: u8 = 1;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    pub version: u8,
    pub dnssec_ok: bool,
}

/// A parsed query borrowing the receive buffer.
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub id: u16,
    pub opcode: u8,
    pub recursion_desired: bool,
    /// Uncompressed wire name including the terminating zero byte.
    pub qname: &'a [u8],
    pub qtype: u16,
    pub qclass: u16,
    /// End of the question section (header + question).
    pub question_end: usize,
    pub edns: Option<Edns>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Too short to hold a header: drop silently.
    #[error("packet shorter than a DNS header")]
    TooShort,
    /// A response, not a query: drop silently (avoids reflection loops).
    #[error("not a query")]
    NotAQuery,
    /// Header is readable but the rest is malformed: answer FORMERR.
    #[error("malformed query")]
    Malformed,
}

fn u16_at(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]))
}

/// Parses a query without allocating.
///
/// # Errors
/// See [`ParseError`].
pub fn parse_query(buf: &[u8]) -> Result<Query<'_>, ParseError> {
    if buf.len() < HEADER_LEN {
        return Err(ParseError::TooShort);
    }
    if buf[2] & 0x80 != 0 {
        return Err(ParseError::NotAQuery);
    }
    let counts = |i: usize| u16_at(buf, 4 + i * 2).unwrap_or(0);
    let (qd, an, ns, ar) = (counts(0), counts(1), counts(2), counts(3));
    if qd != 1 || an != 0 || ns != 0 {
        return Err(ParseError::Malformed);
    }

    let mut pos = HEADER_LEN;
    loop {
        let len = usize::from(*buf.get(pos).ok_or(ParseError::Malformed)?);
        // Compression pointers (and the reserved 0x40/0x80 forms) are not valid in a question.
        if len & 0xC0 != 0 {
            return Err(ParseError::Malformed);
        }
        pos += 1 + len;
        if pos - HEADER_LEN > MAX_NAME {
            return Err(ParseError::Malformed);
        }
        if len == 0 {
            break;
        }
    }
    let name_end = pos;
    let qtype = u16_at(buf, pos).ok_or(ParseError::Malformed)?;
    let qclass = u16_at(buf, pos + 2).ok_or(ParseError::Malformed)?;
    let question_end = pos + 4;

    let edns = if ar >= 1 {
        parse_opt(buf, question_end)?
    } else {
        None
    };

    Ok(Query {
        id: u16::from_be_bytes([buf[0], buf[1]]),
        opcode: (buf[2] >> 3) & 0x0F,
        recursion_desired: buf[2] & 0x01 != 0,
        qname: &buf[HEADER_LEN..name_end],
        qtype,
        qclass,
        question_end,
        edns,
    })
}

/// Reads the first additional record when it is an OPT (RFC 6891 §6.1.2).
fn parse_opt(buf: &[u8], pos: usize) -> Result<Option<Edns>, ParseError> {
    if buf.get(pos) != Some(&0) || u16_at(buf, pos + 1) != Some(TYPE_OPT) {
        return Ok(None);
    }
    let udp_size = u16_at(buf, pos + 3).ok_or(ParseError::Malformed)?;
    let flags = u16_at(buf, pos + 7).ok_or(ParseError::Malformed)?;
    let rdlen = usize::from(u16_at(buf, pos + 9).ok_or(ParseError::Malformed)?);
    if buf.len() < pos + OPT_RR_LEN + rdlen {
        return Err(ParseError::Malformed);
    }
    Ok(Some(Edns {
        udp_size: udp_size.max(512),
        version: buf[pos + 6],
        dnssec_ok: flags & 0x8000 != 0,
    }))
}

/// The parts of a query needed to write its response (no borrow of the buffer).
#[derive(Debug, Clone, Copy)]
pub struct QueryMeta {
    pub opcode: u8,
    pub recursion_desired: bool,
    pub question_end: usize,
    pub edns: Option<Edns>,
}

impl Query<'_> {
    #[must_use]
    pub fn meta(&self) -> QueryMeta {
        QueryMeta {
            opcode: self.opcode,
            recursion_desired: self.recursion_desired,
            question_end: self.question_end,
            edns: self.edns,
        }
    }
}

/// Writes a response in place over the query buffer: header and question are reused, records are
/// appended after the question. Names are written as compression pointers into the question.
#[derive(Debug)]
pub struct ResponseWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    limit: usize,
    counts: [u16; 3],
    edns: bool,
    /// Echo of the query's DO bit in our OPT record (RFC 3225 §3).
    dnssec_ok: bool,
    truncated: bool,
    question_end: usize,
    extended_rcode: u8,
}

/// Owner name of a record being written.
#[derive(Debug, Clone, Copy)]
pub enum Owner<'a> {
    /// Pointer to a suffix of the QNAME at this offset inside the question name.
    Question(usize),
    /// Uncompressed wire name.
    Wire(&'a [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer = 0,
    Authority = 1,
    Additional = 2,
}

impl<'a> ResponseWriter<'a> {
    /// Starts a response for `query`. `limit` is the maximum response size for the transport.
    #[must_use]
    pub fn new(buf: &'a mut [u8], query: &QueryMeta, limit: usize) -> Self {
        let edns = query.edns.is_some();
        let reserve = if edns { OPT_RR_LEN } else { 0 };
        let limit = limit.min(buf.len()).saturating_sub(reserve);
        buf[2] = 0x80 | (query.opcode << 3) | u8::from(query.recursion_desired); // QR, opcode, RD
        buf[3] = 0; // RA=0 (no recursion yet), RCODE set later
        buf[6..12].fill(0);
        Self {
            buf,
            len: query.question_end,
            limit,
            counts: [0; 3],
            edns,
            dnssec_ok: query.edns.is_some_and(|e| e.dnssec_ok),
            truncated: false,
            question_end: query.question_end,
            extended_rcode: 0,
        }
    }

    /// Upper 8 bits of the 12-bit extended RCODE, carried in the OPT record (needs EDNS).
    pub fn set_extended_rcode(&mut self, upper: u8) {
        self.extended_rcode = upper;
    }

    pub fn set_authoritative(&mut self, aa: bool) {
        if aa {
            self.buf[2] |= 0x04;
        } else {
            self.buf[2] &= !0x04;
        }
    }

    /// RA: this server offers recursion to this client (RFC 1035 §4.1.1).
    pub fn set_recursion_available(&mut self, ra: bool) {
        if ra {
            self.buf[3] |= 0x80;
        } else {
            self.buf[3] &= !0x80;
        }
    }

    pub fn set_rcode(&mut self, rcode: u8) {
        self.buf[3] = (self.buf[3] & 0xF0) | (rcode & 0x0F);
    }

    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Appends one record; on overflow marks the response truncated and returns `false`.
    pub fn push(
        &mut self,
        section: Section,
        owner: Owner<'_>,
        rtype: u16,
        ttl: u32,
        rdata: &[u8],
    ) -> bool {
        if self.truncated {
            return false;
        }
        let owner_len = match owner {
            Owner::Question(_) => 2,
            Owner::Wire(name) => name.len(),
        };
        let Ok(rdlen) = u16::try_from(rdata.len()) else {
            return false;
        };
        let need = owner_len + 10 + rdata.len();
        if self.len + need > self.limit {
            // Additional data is optional (RFC 2181 §9): dropping it is not truncation.
            if section != Section::Additional {
                self.truncated = true;
                self.buf[2] |= 0x02; // TC
            }
            return false;
        }
        let out = &mut self.buf[self.len..self.len + need];
        let mut p = match owner {
            Owner::Question(offset) => {
                let ptr = 0xC000 | u16::try_from(HEADER_LEN + offset).unwrap_or(0x3FFF);
                out[..2].copy_from_slice(&ptr.to_be_bytes());
                2
            }
            Owner::Wire(name) => {
                out[..name.len()].copy_from_slice(name);
                name.len()
            }
        };
        for chunk in [rtype.to_be_bytes(), 1u16.to_be_bytes()] {
            out[p..p + 2].copy_from_slice(&chunk);
            p += 2;
        }
        out[p..p + 4].copy_from_slice(&ttl.to_be_bytes());
        out[p + 4..p + 6].copy_from_slice(&rdlen.to_be_bytes());
        out[p + 6..].copy_from_slice(rdata);
        self.len += need;
        self.counts[section as usize] += 1;
        true
    }

    /// Writes counts (and the OPT record) and returns the response length.
    #[must_use]
    pub fn finish(mut self) -> usize {
        if self.truncated {
            // RFC 2181 §9: a truncated UDP answer carries no partial answer set.
            self.counts = [0; 3];
            self.len = self.question_end;
        }
        let mut arcount = self.counts[2];
        if self.edns {
            let opt = &mut self.buf[self.len..self.len + OPT_RR_LEN];
            opt[0] = 0; // root owner
            opt[1..3].copy_from_slice(&TYPE_OPT.to_be_bytes());
            opt[3..5].copy_from_slice(&udp_payload().to_be_bytes());
            opt[5] = self.extended_rcode;
            opt[6..11].fill(0); // version 0, flags, rdlen 0
            if self.dnssec_ok {
                opt[7] = 0x80; // DO
            }
            self.len += OPT_RR_LEN;
            arcount += 1;
        }
        self.buf[4..6].copy_from_slice(&1u16.to_be_bytes());
        self.buf[6..8].copy_from_slice(&self.counts[0].to_be_bytes());
        self.buf[8..10].copy_from_slice(&self.counts[1].to_be_bytes());
        self.buf[10..12].copy_from_slice(&arcount.to_be_bytes());
        self.len
    }
}

/// End of the (possibly compressed) name starting at `pos`.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)?;
        match len & 0xC0 {
            0xC0 => return Some(pos + 2),
            0 if len == 0 => return Some(pos + 1),
            0 => pos += 1 + usize::from(len),
            _ => return None,
        }
    }
}

/// Offset of the OPT record when it is the last record of `msg` (how [`ResponseWriter::finish`]
/// writes it). Fast path for an empty OPT just written; otherwise walks the message (no allocation).
#[must_use]
pub fn trailing_opt(msg: &[u8]) -> Option<usize> {
    let count = |i: usize| u16_at(msg, 4 + i * 2).map_or(0, usize::from);
    if count(3) == 0 {
        return None;
    }
    if let Some(start) = msg.len().checked_sub(OPT_RR_LEN) {
        if start >= HEADER_LEN
            && msg[start] == 0
            && u16_at(msg, start + 1) == Some(TYPE_OPT)
            && u16_at(msg, start + 9) == Some(0)
        {
            return Some(start);
        }
    }
    let mut pos = HEADER_LEN;
    for _ in 0..count(0) {
        pos = skip_name(msg, pos)? + 4;
    }
    let mut last = None;
    for _ in 0..count(1) + count(2) + count(3) {
        let start = pos;
        pos = skip_name(msg, pos)?;
        let rtype = u16_at(msg, pos)?;
        pos += 10 + usize::from(u16_at(msg, pos + 8)?);
        last = Some((start, rtype));
    }
    match last {
        Some((start, TYPE_OPT)) if pos == msg.len() && msg.get(start) == Some(&0) => Some(start),
        _ => None,
    }
}

/// Appends one EDNS option to the OPT record at `opt`, which must end `buf[..len]`. Returns the new
/// length, or `None` (nothing written) when it would exceed `limit` or the buffer.
#[must_use]
pub fn push_option_at(
    buf: &mut [u8],
    len: usize,
    opt: usize,
    limit: usize,
    code: u16,
    data: &[u8],
) -> Option<usize> {
    let end = len.checked_add(4 + data.len())?;
    let data_len = u16::try_from(data.len()).ok()?;
    let rdlen = u16_at(buf, opt + 9)?.checked_add(4 + data_len)?;
    if end > limit.min(buf.len()) {
        return None;
    }
    buf[opt + 9..opt + 11].copy_from_slice(&rdlen.to_be_bytes());
    buf[len..len + 2].copy_from_slice(&code.to_be_bytes());
    buf[len + 2..len + 4].copy_from_slice(&data_len.to_be_bytes());
    buf[len + 4..end].copy_from_slice(data);
    Some(end)
}

/// [`push_option_at`] on the trailing OPT record of `buf[..len]` (located with [`trailing_opt`]).
#[must_use]
pub fn push_option(
    buf: &mut [u8],
    len: usize,
    limit: usize,
    code: u16,
    data: &[u8],
) -> Option<usize> {
    let opt = trailing_opt(&buf[..len])?;
    push_option_at(buf, len, opt, limit, code, data)
}

/// Header-only FORMERR for queries whose question could not be parsed (RFC 1035 §4.1.1).
#[must_use]
pub fn formerr_header(buf: &mut [u8]) -> usize {
    buf[2] = (buf[2] & 0x79) | 0x80; // keep opcode + RD, set QR, clear AA/TC
    buf[3] = rcode::FORMERR;
    buf[4..HEADER_LEN].fill(0);
    HEADER_LEN
}

/// Minimal error response (header + question) written in place.
#[must_use]
pub fn error_response(buf: &mut [u8], query: &QueryMeta, code: u8) -> usize {
    let mut w = ResponseWriter::new(buf, query, usize::MAX);
    w.set_rcode(code);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_append_to_the_trailing_opt() {
        // Query for `a.` A with an empty OPT record.
        let query = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x01a\x00\x00\x01\x00\x01\x00\x00)\x04\xd0\x00\x00\x00\x00\x00\x00";
        let mut buf = [0u8; 128];
        buf[..query.len()].copy_from_slice(query);
        let meta = parse_query(query).expect("query").meta();
        let mut w = ResponseWriter::new(&mut buf, &meta, 512);
        w.push(Section::Answer, Owner::Question(0), 1, 60, &[192, 0, 2, 1]);
        let len = w.finish();
        let opt = trailing_opt(&buf[..len]).expect("opt");
        let len = push_option_at(&mut buf, len, opt, 512, 15, &[0, 6]).expect("ede");
        // Walk path (OPT no longer empty) finds the same record.
        assert_eq!(trailing_opt(&buf[..len]), Some(opt));
        let len = push_option(&mut buf, len, 512, 3, b"ns1").expect("nsid");
        assert_eq!(u16_at(&buf, opt + 9), Some(6 + 7));
        assert!(
            push_option(&mut buf, len, len + 3, 3, b"x").is_none(),
            "over the limit"
        );
    }
}
