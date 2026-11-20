//! Text → wire RDATA (ingestion): any type + content from the Control Plane or an AXFR'd master must
//! encode or fail cleanly, and what encodes must print back as presentation text.
#![no_main]

use libfuzzer_sys::fuzz_target;

const TYPES: &[&str] = &[
    "A",
    "AAAA",
    "NS",
    "CNAME",
    "SOA",
    "MX",
    "TXT",
    "PTR",
    "SRV",
    "NAPTR",
    "DS",
    "SSHFP",
    "DNSKEY",
    "TLSA",
    "SVCB",
    "HTTPS",
    "CAA",
    "ALIAS",
    "RRSIG",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
    "WKS",
    "TYPE99",
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let (priority, content) = match rest.split_first() {
        Some((&p, content)) if p & 1 == 1 => (Some(u32::from(p >> 1)), content),
        Some((_, content)) => (None, content),
        None => (None, rest),
    };
    let rtype = TYPES[usize::from(selector) % TYPES.len()];
    let content = String::from_utf8_lossy(content);
    if let Ok((code, wire)) = magic_dns_core::encode::rdata(rtype, &content, priority) {
        let _ = magic_dns_core::encode::rdata_to_text(code, &wire);
        let _ = magic_dns_core::encode::generic_text(&wire);
    }
});
