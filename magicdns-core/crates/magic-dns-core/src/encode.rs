//! Text → wire RDATA at ingestion time, via hickory-proto (ADR-009: never on the hot path).
//! Names inside RDATA are written uncompressed so the bytes can be copied into any response.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, SOA, TXT};
use hickory_proto::rr::{Name, RData};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};

pub mod rtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const PTR: u16 = 12;
    pub const SRV: u16 = 33;
    pub const NAPTR: u16 = 35;
    pub const DS: u16 = 43;
    pub const SSHFP: u16 = 44;
    pub const DNSKEY: u16 = 48;
    pub const TLSA: u16 = 52;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const CAA: u16 = 257;
    /// ALIAS/ANAME flattening target (docs/14 §3). Private-use code (RFC 6895 §3.1): stored in
    /// LMDB, never answered, transferred or listed as such.
    pub const ALIAS: u16 = 65401;
}

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("unsupported record type {0}")]
    UnsupportedType(String),
    #[error("invalid {rtype} content {content:?}: {reason}")]
    InvalidContent {
        rtype: String,
        content: String,
        reason: String,
    },
}

fn invalid(rtype: &str, content: &str, reason: &impl ToString) -> EncodeError {
    EncodeError::InvalidContent {
        rtype: rtype.into(),
        content: content.into(),
        reason: reason.to_string(),
    }
}

/// Numeric code of a textual record type supported by the data plane.
#[must_use]
pub fn type_code(rtype: &str) -> Option<u16> {
    Some(match rtype {
        "A" => rtype::A,
        "NS" => rtype::NS,
        "CNAME" => rtype::CNAME,
        "SOA" => rtype::SOA,
        "MX" => rtype::MX,
        "TXT" => rtype::TXT,
        "AAAA" => rtype::AAAA,
        "PTR" => rtype::PTR,
        "SRV" => rtype::SRV,
        "NAPTR" => rtype::NAPTR,
        "SSHFP" => rtype::SSHFP,
        "TLSA" => rtype::TLSA,
        "SVCB" => rtype::SVCB,
        "HTTPS" => rtype::HTTPS,
        "CAA" => rtype::CAA,
        "ALIAS" | "ANAME" => rtype::ALIAS,
        // DS/DNSKEY may be typed by hand (docs/14 §3); the signer's DNSSEC records come in RFC 3597 form.
        "DS" => rtype::DS,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => rtype::DNSKEY,
        "NSEC3" => 50,
        "NSEC3PARAM" => 51,
        _ => return None,
    })
}

fn name(rtype: &str, text: &str) -> Result<Name, EncodeError> {
    let mut n = Name::from_ascii(text).map_err(|e| invalid(rtype, text, &e))?;
    n.set_fqdn(true);
    Ok(n)
}

fn emit(rdata: &RData) -> Result<Vec<u8>, EncodeError> {
    let mut buf = Vec::with_capacity(64);
    let mut encoder = BinEncoder::new(&mut buf);
    encoder.set_name_encoding(NameEncoding::Uncompressed);
    rdata
        .emit(&mut encoder)
        .map_err(|e| invalid("RDATA", "", &e))?;
    Ok(buf)
}

/// Encodes one record's content (as published by the Control Plane) into wire RDATA.
///
/// # Errors
/// Unsupported type or content that does not parse.
pub fn rdata(
    rtype: &str,
    content: &str,
    priority: Option<u32>,
) -> Result<(u16, Vec<u8>), EncodeError> {
    // RFC 3597 generic form carries any type verbatim (DNSSEC records from the signer, AXFR'd secondaries).
    if let Some(generic) = content.strip_prefix("\\# ") {
        let code = type_code(rtype)
            .or_else(|| {
                rtype
                    .parse::<hickory_proto::rr::RecordType>()
                    .ok()
                    .map(u16::from)
            })
            .ok_or_else(|| EncodeError::UnsupportedType(rtype.into()))?;
        return Ok((code, generic_rdata(rtype, generic)?));
    }
    let code = type_code(rtype).ok_or_else(|| EncodeError::UnsupportedType(rtype.into()))?;
    let data = match code {
        rtype::A => RData::A(A(content
            .parse::<Ipv4Addr>()
            .map_err(|e| invalid(rtype, content, &e))?)),
        rtype::AAAA => RData::AAAA(AAAA(
            content
                .parse::<Ipv6Addr>()
                .map_err(|e| invalid(rtype, content, &e))?,
        )),
        rtype::CNAME => RData::CNAME(CNAME(name(rtype, content)?)),
        rtype::NS => RData::NS(NS(name(rtype, content)?)),
        rtype::MX => {
            let preference =
                u16::try_from(priority.unwrap_or(0)).map_err(|e| invalid(rtype, content, &e))?;
            RData::MX(MX::new(preference, name(rtype, content)?))
        }
        // Character-strings are limited to 255 bytes (RFC 1035 §3.3.14): split long text.
        rtype::TXT => RData::TXT(TXT::new(
            content
                .as_bytes()
                .chunks(255)
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect(),
        )),
        rtype::ALIAS => return Ok((code, name_wire(content)?)),
        rtype::DNSKEY => return Ok((code, dnskey(content)?)),
        // SRV keeps its priority in its own column, like MX (docs/14 §3).
        rtype::SRV => parse_text(rtype, code, &format!("{} {content}", priority.unwrap_or(0)))?,
        rtype::PTR
        | rtype::NAPTR
        | rtype::DS
        | rtype::SSHFP
        | rtype::TLSA
        | rtype::SVCB
        | rtype::HTTPS
        | rtype::CAA => parse_text(rtype, code, content)?,
        _ => return Err(EncodeError::UnsupportedType(rtype.into())),
    };
    Ok((code, emit(&data)?))
}

/// Presentation-format RDATA parsed by hickory (absolute names only: the Control Plane sends FQDNs).
fn parse_text(rtype: &str, code: u16, text: &str) -> Result<RData, EncodeError> {
    RData::try_from_str(hickory_proto::rr::RecordType::from(code), text)
        .map_err(|e| invalid(rtype, text, &e))
}

/// DNSKEY `flags protocol algorithm base64` (RFC 4034 §5.1; hickory does not parse it from text).
fn dnskey(content: &str) -> Result<Vec<u8>, EncodeError> {
    use base64::Engine as _;
    let bad = |reason: &str| invalid("DNSKEY", content, &reason);
    let mut parts = content.split_whitespace();
    let mut number = |what: &str| -> Result<u16, EncodeError> {
        parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| bad(what))
    };
    let flags = number("flags")?;
    let protocol = u8::try_from(number("protocol")?).map_err(|_| bad("protocol"))?;
    let algorithm = u8::try_from(number("algorithm")?).map_err(|_| bad("algorithm"))?;
    let key: String = parts.collect();
    // Padding optional: the Control Plane normalizes it, older input may lack it.
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let key = lenient
        .decode(key)
        .map_err(|_| bad("public key is not base64"))?;
    if key.is_empty() {
        return Err(bad("empty public key"));
    }
    Ok([&flags.to_be_bytes()[..], &[protocol, algorithm], &key].concat())
}

/// SOA RDATA. `admin_email` ("dns.team@corp.test") becomes the RNAME `dns\.team.corp.test.`.
///
/// # Errors
/// Invalid names.
pub fn soa_rdata(
    primary_ns: &str,
    admin_email: &str,
    serial: u32,
    timers: [u32; 4],
) -> Result<Vec<u8>, EncodeError> {
    let rname = match admin_email.split_once('@') {
        Some((local, domain)) => format!("{}.{domain}", local.replace('.', "\\.")),
        None => admin_email.to_owned(),
    };
    let [refresh, retry, expire, minimum] = timers;
    let as_i32 = |v: u32| i32::try_from(v).unwrap_or(i32::MAX);
    emit(&RData::SOA(SOA::new(
        name("SOA", primary_ns)?,
        name("SOA", &rname)?,
        serial,
        as_i32(refresh),
        as_i32(retry),
        as_i32(expire),
        minimum,
    )))
}

/// RFC 3597 §5 generic RDATA: `<length> <hex>` (hex may be split by spaces).
fn generic_rdata(rtype: &str, text: &str) -> Result<Vec<u8>, EncodeError> {
    let bad = || invalid(rtype, text, &"malformed RFC 3597 generic RDATA");
    let (len, hex) = text.trim().split_once(' ').unwrap_or((text.trim(), ""));
    let len: usize = len.parse().map_err(|_| bad())?;
    let hex: String = hex.split_whitespace().collect();
    if len > usize::from(u16::MAX) || hex.len() != len * 2 || !hex.is_ascii() {
        return Err(bad());
    }
    (0..len)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad()))
        .collect()
}

/// RFC 3597 generic text for raw RDATA (how the node hands DNSSEC records to the store).
#[must_use]
pub fn generic_text(rdata: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = format!("\\# {} ", rdata.len());
    for b in rdata {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Presentation form (RFC 1035 §5.1) of wire RDATA, for administration and diagnostics; RFC 3597
/// generic form when hickory cannot decode it (e.g. empty RDATA, which `NULL::with` asserts against).
#[must_use]
pub fn rdata_to_text(rtype: u16, rdata: &[u8]) -> String {
    use hickory_proto::rr::RecordType;
    use hickory_proto::serialize::binary::{BinDecoder, Restrict};

    let mut decoder = BinDecoder::new(rdata);
    let len = Restrict::new(u16::try_from(rdata.len()).unwrap_or(u16::MAX));
    RData::read(&mut decoder, RecordType::from(rtype), len)
        .map_or_else(|_| generic_text(rdata), |r| r.to_string())
}

/// Textual name of a numeric record type (`28` → `AAAA`).
#[must_use]
pub fn type_name(rtype: u16) -> String {
    hickory_proto::rr::RecordType::from(rtype).to_string()
}

/// Uncompressed, lowercase wire form of a textual name (owner names of glue records).
///
/// # Errors
/// Invalid name.
pub fn name_wire(fqdn: &str) -> Result<Vec<u8>, EncodeError> {
    let mut buf = Vec::with_capacity(fqdn.len() + 2);
    let mut encoder = BinEncoder::new(&mut buf);
    encoder.set_name_encoding(NameEncoding::UncompressedLowercase);
    name("name", fqdn)?
        .emit(&mut encoder)
        .map_err(|e| invalid("name", fqdn, &e))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_basic_types() {
        assert_eq!(rdata("A", "192.0.2.1", None).expect("A").1, [192, 0, 2, 1]);
        assert_eq!(
            rdata("AAAA", "2001:db8::1", None).expect("AAAA").1.len(),
            16
        );
        assert_eq!(
            rdata("CNAME", "cdn.example.net.", None).expect("CNAME").1,
            b"\x03cdn\x07example\x03net\x00"
        );
        assert_eq!(
            rdata("MX", "mail.corp.test.", Some(10)).expect("MX").1[..2],
            [0, 10]
        );
        assert!(rdata("A", "nope", None).is_err());
        assert!(rdata("SRV", "x", None).is_err());
        assert!(rdata("WKS", "x", None).is_err());
    }

    #[test]
    fn encodes_the_onda_10_types() {
        // SRV: priority column + `weight port target`, target never compressed (RFC 2782).
        assert_eq!(
            rdata("SRV", "5 5060 sip.corp.test.", Some(10))
                .expect("SRV")
                .1,
            b"\x00\x0a\x00\x05\x13\xc4\x03sip\x04corp\x04test\x00"
        );
        assert_eq!(
            rdata("PTR", "host.corp.test.", None).expect("PTR").1,
            b"\x04host\x04corp\x04test\x00"
        );
        assert_eq!(
            rdata("CAA", "0 issue \"letsencrypt.org\"", None)
                .expect("CAA")
                .1,
            b"\x00\x05issueletsencrypt.org"
        );
        let dnskey = rdata("DNSKEY", "257 3 13 AQID", None).expect("DNSKEY").1;
        assert_eq!(dnskey, [1, 1, 3, 13, 1, 2, 3]);
        assert_eq!(
            rdata("ALIAS", "lb.cdn.example.", None).expect("ALIAS"),
            (rtype::ALIAS, b"\x02lb\x03cdn\x07example\x00".to_vec())
        );
        for (t, c) in [
            (
                "NAPTR",
                "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.corp.test.",
            ),
            (
                "DS",
                "60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A",
            ),
            (
                "TLSA",
                "3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            ),
            (
                "SSHFP",
                "4 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            ),
            ("HTTPS", "1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1"),
            ("SVCB", "1 svc.corp.test. alpn=h2"),
        ] {
            assert!(rdata(t, c, None).is_ok(), "{t} {c}");
        }
        assert!(rdata("CAA", "oops", None).is_err());
        assert!(rdata("DNSKEY", "257 3 13 !!", None).is_err());
    }

    /// The Control Plane's normalized samples (docs/fixtures, checked against its validator) must all
    /// encode here: a rejected record would make the node refuse the whole zone.
    #[test]
    fn control_plane_samples_encode() {
        let samples: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../../../docs/fixtures/record_types.json"))
                .expect("fixture");
        for s in &samples {
            let (t, c) = (
                s["type"].as_str().expect("type"),
                s["content"].as_str().expect("content"),
            );
            let priority = s["priority"]
                .as_u64()
                .map(|p| u32::try_from(p).expect("u32"));
            let (code, wire) = rdata(t, c, priority).unwrap_or_else(|e| panic!("{t} {c}: {e}"));
            if code == rtype::HTTPS || code == rtype::SVCB {
                // RFC 9460 §2.2: SvcParamKeys strictly ascending on the wire.
                let mut pos = 2;
                while wire[pos] != 0 {
                    pos += 1 + usize::from(wire[pos]);
                }
                pos += 1;
                let mut last = None;
                while pos + 4 <= wire.len() {
                    let key = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                    let len = usize::from(u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]));
                    assert!(last < Some(key), "{t}: keys out of order in {c}");
                    last = Some(key);
                    pos += 4 + len;
                }
                assert_eq!(pos, wire.len(), "{t}: SvcParams framing");
            }
        }
        assert_eq!(samples.len(), 11);
    }
    #[test]
    fn soa_names_are_never_compressed() {
        let soa = soa_rdata(
            "ns1.corp.test.",
            "dns.team@corp.test",
            2_026_112_001,
            [3600, 600, 1_209_600, 300],
        )
        .expect("soa");
        // RNAME spelled out in full (not a pointer to the shared "corp.test" suffix of MNAME).
        assert!(soa.starts_with(b"\x03ns1\x04corp\x04test\x00\x08dns.team\x04corp\x04test\x00"));
    }

    /// Fuzz regressions (`fuzz/`, target `encode_rdata`).
    #[test]
    fn fuzz_regressions() {
        // Empty generic RDATA of a type hickory cannot decode empty: printed generically, no panic.
        let (code, wire) = rdata("TLSA", "\\# 0 ", None).expect("generic");
        assert_eq!(rdata_to_text(code, &wire), "\\# 0 ");
        // A declared length past any RDATA (64 KiB) is refused, not multiplied into an overflow.
        assert!(rdata("SRV", "\\# 0000014078953120434720313", None).is_err());
    }

    #[test]
    fn long_txt_is_split_into_character_strings() {
        let text = "x".repeat(300);
        let wire = rdata("TXT", &text, None).expect("txt").1;
        assert_eq!(wire[0], 255);
        assert_eq!(wire[256], 45);
    }
}
