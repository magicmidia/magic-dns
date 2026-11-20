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
        // DNSSEC types: produced by the gateway's signer, only in RFC 3597 generic form (`\# len hex`).
        "DS" => 43,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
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
        _ => return Err(EncodeError::UnsupportedType(rtype.into())),
    };
    Ok((code, emit(&data)?))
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
    if hex.len() != len * 2 || !hex.is_ascii() {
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

/// Presentation form (RFC 1035 §5.1) of wire RDATA, for administration and diagnostics.
#[must_use]
pub fn rdata_to_text(rtype: u16, rdata: &[u8]) -> String {
    use hickory_proto::rr::RecordType;
    use hickory_proto::rr::rdata::NULL;
    use hickory_proto::serialize::binary::{BinDecoder, Restrict};

    let mut decoder = BinDecoder::new(rdata);
    let len = Restrict::new(u16::try_from(rdata.len()).unwrap_or(u16::MAX));
    RData::read(&mut decoder, RecordType::from(rtype), len).map_or_else(
        |_| RData::NULL(NULL::with(rdata.to_vec())).to_string(),
        |r| r.to_string(),
    )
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

    #[test]
    fn long_txt_is_split_into_character_strings() {
        let text = "x".repeat(300);
        let wire = rdata("TXT", &text, None).expect("txt").1;
        assert_eq!(wire[0], 255);
        assert_eq!(wire[256], 45);
    }
}
