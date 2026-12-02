//! Wildcard synthesis (RFC 4592) and its DNSSEC proofs (RFC 4035 §3.1.3.3/4, RFC 5155 §7.2.5/6).
#![allow(clippy::expect_used)] // test helpers

use hickory_proto::dnssec::Nsec3HashAlgorithm;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use magic_dns_core::encode::generic_text;
use magic_dns_core::resolve::{Transport, answer};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData};

fn rec(name: &str, rtype: &str, content: &str) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: rtype.into(),
        content: content.into(),
        ttl: 300,
        priority: None,
    }
}

/// RRSIG RDATA covering `covered` with `labels` (owner labels without the `*`), signer `wild.test.`.
fn rrsig(covered: u16, labels: u8) -> String {
    let mut r = covered.to_be_bytes().to_vec();
    r.extend([13, labels]);
    r.extend(300u32.to_be_bytes());
    r.extend([0xFF; 8]); // expiration, inception
    r.extend([0, 1]); // key tag
    r.extend(b"\x04wild\x04test\x00");
    r.extend([0xAB; 64]);
    generic_text(&r)
}

fn hash(name: &str) -> String {
    let h = Nsec3HashAlgorithm::SHA1
        .hash(&[], &Name::from_ascii(name).expect("name"), 0)
        .expect("hash");
    base32hex(h.as_ref())
}

fn base32hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `wild.test.`: `*` (A + RRSIG), `b` (TXT), ENT `ent` (under `x.ent`), `*.c` CNAME, delegation `sub`.
/// `denial`: none, NSEC or NSEC3 (signed zones get a DNSKEY in RFC 3597 form).
fn store(denial: Option<&str>) -> (tempfile::TempDir, Store) {
    let mut records = vec![
        rec("wild.test.", "NS", "ns.wild.test."),
        rec("ns.wild.test.", "A", "192.0.2.53"),
        rec("*.wild.test.", "A", "192.0.2.7"),
        rec("*.wild.test.", "RRSIG", &rrsig(1, 2)),
        rec("b.wild.test.", "TXT", "b"),
        rec("x.ent.wild.test.", "A", "192.0.2.8"),
        rec("*.c.wild.test.", "CNAME", "ns.wild.test."),
        rec("sub.wild.test.", "NS", "ns.elsewhere.example."),
        rec("*.al.wild.test.", "ALIAS", "ns.wild.test."),
    ];
    let owners = [
        "wild.test.",
        "*.wild.test.",
        "b.wild.test.",
        "*.c.wild.test.",
        "*.al.wild.test.",
        "x.ent.wild.test.",
        "ns.wild.test.",
        "sub.wild.test.",
    ];
    if let Some(kind) = denial {
        records.push(rec(
            "wild.test.",
            "DNSKEY",
            &generic_text(&[1, 1, 3, 13, 1, 2]),
        ));
        for owner in owners {
            if kind == "NSEC" {
                records.push(rec(owner, "NSEC", &generic_text(b"\x00\x00\x01\x40")));
            } else {
                let nsec3 = [&[1, 0, 0, 0, 0, 20][..], &[0u8; 20]].concat();
                records.push(rec(
                    &format!("{}.wild.test.", hash(owner)),
                    "NSEC3",
                    &generic_text(&nsec3),
                ));
            }
        }
        if kind == "NSEC3" {
            records.push(rec(
                "wild.test.",
                "NSEC3PARAM",
                &generic_text(&[1, 0, 0, 0, 0]),
            ));
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(dir.path(), 16 << 20).expect("open");
    store
        .replace_zone(&ZoneData {
            zone_id: "W".into(),
            name: "wild.test.".into(),
            serial: 1,
            soa: SoaData {
                primary_ns: "ns.wild.test.".into(),
                admin_email: "h@wild.test".into(),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 60,
            },
            records,
            ..ZoneData::default()
        })
        .expect("replace");
    (dir, store)
}

fn ask(store: &Store, name: &str, rtype: RecordType, dnssec: bool) -> Message {
    let mut q = Message::new(7, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
    if dnssec {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        q.set_edns(edns);
    }
    let bytes = q.to_vec().expect("encode");
    let mut buf = vec![0u8; 65_535];
    buf[..bytes.len()].copy_from_slice(&bytes);
    let len = answer(store, &mut buf, bytes.len(), Transport::Tcp).expect("response");
    Message::from_vec(&buf[..len]).expect("decodes")
}

fn owners(records: &[hickory_proto::rr::Record], rtype: RecordType) -> Vec<String> {
    records
        .iter()
        .filter(|r| r.record_type() == rtype)
        .map(|r| r.name.to_ascii())
        .collect()
}

#[test]
fn wildcard_synthesis_follows_rfc_4592() {
    let (_d, s) = store(None);
    let r = ask(&s, "a.q.wild.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.metadata.authoritative);
    assert_eq!(owners(&r.answers, RecordType::A), ["a.q.wild.test."]);
    assert!(matches!(&r.answers[0].data, RData::A(a) if a.0.octets() == [192, 0, 2, 7]));

    // `b` exists: `*.wild.test` is not its wildcard, and `*.b` does not exist.
    let r = ask(&s, "a.b.wild.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    // An empty non-terminal blocks the wildcard.
    let r = ask(&s, "ent.wild.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty(), "ENT: NODATA, not the wildcard");
    // Wildcard without the type: NODATA with the SOA.
    let r = ask(&s, "a.q.wild.test.", RecordType::MX, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty(), "NODATA");
    assert_eq!(owners(&r.authorities, RecordType::SOA), ["wild.test."]);
    // CNAME wildcard is synthesized under the QNAME.
    let r = ask(&s, "q.c.wild.test.", RecordType::A, false);
    assert_eq!(owners(&r.answers, RecordType::CNAME), ["q.c.wild.test."]);
    // Never below a delegation.
    let r = ask(&s, "x.sub.wild.test.", RecordType::A, false);
    assert!(
        r.answers.is_empty() && !r.metadata.authoritative,
        "referral"
    );
    assert_eq!(owners(&r.authorities, RecordType::NS), ["sub.wild.test."]);
    // An ALIAS wildcard is flattened like an exact-name ALIAS.
    let mut q = Message::new(7, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(
        Name::from_ascii("x.al.wild.test.").expect("name"),
        RecordType::A,
    ));
    let bytes = q.to_vec().expect("encode");
    let mut buf = vec![0u8; 512];
    buf[..bytes.len()].copy_from_slice(&bytes);
    let out =
        magic_dns_core::resolve::answer_with(&s, 0, &mut buf, bytes.len(), Transport::Udp, false);
    let magic_dns_core::resolve::Outcome::Upstream(route) = out else {
        panic!("ALIAS route expected: {out:?}");
    };
    let alias =
        magic_dns_core::resolve::alias_target(&s, &buf[..bytes.len()], route).expect("alias");
    assert_eq!(alias.target, b"\x02ns\x04wild\x04test\x00");
}

#[test]
fn wildcard_answers_carry_nsec_proofs() {
    let (_d, s) = store(Some("NSEC"));
    let r = ask(&s, "a.q.wild.test.", RecordType::A, true);
    let sigs: Vec<_> = r
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::RRSIG)
        .collect();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].name.to_ascii(), "a.q.wild.test.");
    let RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(sig)) = &sigs[0].data else {
        panic!("RRSIG expected: {:?}", sigs[0].data);
    };
    assert_eq!(
        sig.input().num_labels,
        2,
        "Labels < QNAME labels: wildcard expansion"
    );
    // The NSEC covering the QNAME proves no closer match exists.
    // Canonical order: ... ns < q < sub, so ns.wild.test's NSEC covers a.q.wild.test.
    assert_eq!(owners(&r.authorities, RecordType::NSEC), ["ns.wild.test."]);

    let r = ask(&s, "a.q.wild.test.", RecordType::MX, true);
    assert_eq!(
        owners(&r.authorities, RecordType::NSEC),
        ["ns.wild.test.", "*.wild.test."],
        "covering NSEC + the wildcard's own NSEC (type absent)"
    );
}

#[test]
fn wildcard_answers_carry_nsec3_proofs() {
    let (_d, s) = store(Some("NSEC3"));
    let wildcard = format!("{}.wild.test.", hash("*.wild.test."));
    let apex = format!("{}.wild.test.", hash("wild.test."));

    let r = ask(&s, "a.q.wild.test.", RecordType::A, true);
    let proof = owners(&r.authorities, RecordType::NSEC3);
    assert_eq!(
        proof.len(),
        1,
        "only the next closer name is covered: {proof:?}"
    );

    let r = ask(&s, "a.q.wild.test.", RecordType::MX, true);
    let proof = owners(&r.authorities, RecordType::NSEC3);
    assert!(proof.contains(&apex), "closest encloser matches: {proof:?}");
    assert!(proof.contains(&wildcard), "wildcard matches: {proof:?}");
}
