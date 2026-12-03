//! Differential tests (ADR-009): responses written by our hot path must decode with hickory-proto
//! and carry the expected authoritative semantics.
#![allow(clippy::expect_used)] // test helpers

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use magic_dns_core::resolve::{Transport, answer};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};

fn rec(name: &str, rtype: &str, content: &str, priority: Option<u32>) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: rtype.into(),
        content: content.into(),
        ttl: 300,
        priority,
    }
}

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(dir.path(), 16 << 20).expect("open");
    store
        .replace_zone(&ZoneData {
            zone_id: "01ZONE".into(),
            name: "corp.test.".into(),
            serial: 2_026_112_001,
            soa: SoaData {
                primary_ns: "ns1.corp.test.".into(),
                admin_email: "hostmaster@corp.test".into(),
                refresh: 3600,
                retry: 600,
                expire: 1_209_600,
                minimum: 120,
            },
            records: vec![
                rec("corp.test.", "NS", "ns1.corp.test.", None),
                rec("ns1.corp.test.", "A", "192.0.2.53", None),
                rec("www.corp.test.", "A", "192.0.2.10", None),
                rec("www.corp.test.", "A", "192.0.2.11", None),
                rec("www.corp.test.", "AAAA", "2001:db8::10", None),
                rec("alias.corp.test.", "CNAME", "www.corp.test.", None),
                rec("corp.test.", "MX", "mail.corp.test.", Some(10)),
                rec("api.v1.corp.test.", "TXT", "hello", None),
                rec("sub.corp.test.", "NS", "ns.sub.corp.test.", None),
                rec("ns.sub.corp.test.", "A", "192.0.2.99", None),
            ],
            kind: ZoneKind::Native,
            forwarders: vec![],
            transfer: magic_dns_core::store::TransferData::default(),
            tsig: None,
            view: 0,
        })
        .expect("replace");
    (dir, store)
}

fn ask(store: &Store, name: &str, rtype: RecordType, edns: bool) -> Message {
    let mut q = Message::new(0xBEEF, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
    if edns {
        q.set_edns(Edns::new());
    }
    let bytes = q.to_vec().expect("encode");
    let mut buf = [0u8; 4096];
    buf[..bytes.len()].copy_from_slice(&bytes);
    let len = answer(store, &mut buf, bytes.len(), Transport::Udp).expect("response");
    Message::from_vec(&buf[..len]).expect("hickory decodes our response")
}

/// `[hardening] minimal_responses = false`: positive answers carry the zone NS and their glue.
#[test]
fn non_minimal_answers_add_ns_and_glue() {
    use magic_dns_core::resolve::{Outcome, answer_in};
    let (_d, s) = store();
    for minimal in [true, false] {
        let mut q = Message::new(1, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("www.corp.test.").expect("name"),
            RecordType::A,
        ));
        let bytes = q.to_vec().expect("encode");
        let mut buf = [0u8; 4096];
        buf[..bytes.len()].copy_from_slice(&bytes);
        let out = answer_in(
            &s,
            0,
            true,
            &mut buf,
            bytes.len(),
            Transport::Udp,
            false,
            minimal,
            &|_| false,
        );
        let Outcome::Respond(n) = out else {
            panic!("expected a response, got {out:?}");
        };
        let r = Message::from_vec(&buf[..n]).expect("decodes");
        assert_eq!(r.answers.len(), 2);
        let (ns, glue) = (r.authorities.len(), r.additionals.len());
        assert_eq!((ns, glue), if minimal { (0, 0) } else { (1, 1) });
    }
}

#[test]
fn answers_rrset_authoritatively() {
    let (_d, s) = store();
    let r = ask(&s, "WWW.corp.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.metadata.authoritative);
    assert_eq!(r.metadata.id, 0xBEEF);
    assert_eq!(r.answers.len(), 2);
    assert!(
        r.answers
            .iter()
            .all(|a| a.name == Name::from_ascii("WWW.corp.test.").expect("n") && a.ttl == 300)
    );
}

#[test]
fn nodata_nxdomain_and_empty_non_terminal() {
    let (_d, s) = store();
    let nodata = ask(&s, "www.corp.test.", RecordType::TXT, false);
    assert_eq!(nodata.metadata.response_code, ResponseCode::NoError);
    assert_eq!(nodata.answers.len(), 0);
    assert_eq!(nodata.authorities[0].record_type(), RecordType::SOA);
    assert_eq!(nodata.authorities[0].ttl, 120);
    assert_eq!(
        nodata.authorities[0].name,
        Name::from_ascii("corp.test.").expect("n")
    );

    let nx = ask(&s, "nope.corp.test.", RecordType::A, false);
    assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);
    assert!(nx.metadata.authoritative);

    let ent = ask(&s, "v1.corp.test.", RecordType::A, false);
    assert_eq!(
        ent.metadata.response_code,
        ResponseCode::NoError,
        "empty non-terminal is NODATA"
    );
}

#[test]
fn cname_soa_and_mx() {
    let (_d, s) = store();
    let c = ask(&s, "alias.corp.test.", RecordType::A, false);
    assert!(
        matches!(&c.answers[0].data, RData::CNAME(t) if t.0 == Name::from_ascii("www.corp.test.").expect("n"))
    );

    let soa = ask(&s, "corp.test.", RecordType::SOA, false);
    assert!(matches!(&soa.answers[0].data, RData::SOA(x) if x.serial == 2_026_112_001));

    let mx = ask(&s, "corp.test.", RecordType::MX, false);
    assert!(matches!(&mx.answers[0].data, RData::MX(m) if m.preference == 10));
}

#[test]
fn delegation_returns_referral_with_glue() {
    let (_d, s) = store();
    let r = ask(&s, "host.sub.corp.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(!r.metadata.authoritative);
    assert_eq!(r.answers.len(), 0);
    assert_eq!(r.authorities[0].record_type(), RecordType::NS);
    assert_eq!(
        r.authorities[0].name,
        Name::from_ascii("sub.corp.test.").expect("n")
    );
    assert!(matches!(&r.additionals[0].data, RData::A(a) if a.0.octets() == [192, 0, 2, 99]));
}

#[test]
fn edns_is_echoed_and_foreign_zones_refused() {
    let (_d, s) = store();
    let r = ask(&s, "www.corp.test.", RecordType::AAAA, true);
    assert!(r.edns.is_some());
    assert_eq!(r.answers.len(), 1);

    let refused = ask(&s, "example.org.", RecordType::A, false);
    assert_eq!(refused.metadata.response_code, ResponseCode::Refused);
}

#[test]
fn malformed_and_responses_are_handled() {
    let (_d, s) = store();
    let mut buf = [0u8; 512];
    buf[..12].copy_from_slice(&[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    buf[12] = 0xC0; // compression pointer in the question: FORMERR
    assert_eq!(answer(&s, &mut buf, 14, Transport::Udp), Some(12));
    assert_eq!(buf[3] & 0x0F, 1);

    let mut resp = [0u8; 12];
    resp[2] = 0x80; // QR=1: never answer responses
    assert_eq!(answer(&s, &mut resp, 12, Transport::Udp), None);
}

#[test]
fn replacing_and_deleting_zones() {
    let (_d, s) = store();
    assert_eq!(
        s.zone_serials().expect("serials"),
        vec![("01ZONE".to_string(), 2_026_112_001)]
    );
    assert!(s.delete_zone("01ZONE").expect("delete"));
    let r = ask(&s, "www.corp.test.", RecordType::A, false);
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert_eq!(s.zone_serials().expect("serials").len(), 0);
}

/// Split-horizon (docs/14 §1): a view overrides the default only for the zones it has; ALIAS
/// owners route to the resolver and the private type is never answered.
#[test]
#[allow(clippy::too_many_lines)] // one split-horizon scenario, ALIAS cases included
fn views_overlay_the_default_and_alias_routes_upstream() {
    use magic_dns_core::resolve::{Outcome, Route, alias_target, answer_with};
    let (_d, s) = store();
    let mut internal = ZoneData {
        zone_id: "01INTERNAL".into(),
        name: "corp.test.".into(),
        serial: 7,
        soa: SoaData {
            primary_ns: "ns1.corp.test.".into(),
            admin_email: "hostmaster@corp.test".into(),
            refresh: 3600,
            retry: 600,
            expire: 1_209_600,
            minimum: 120,
        },
        records: vec![
            rec("www.corp.test.", "A", "10.0.0.10", None),
            RecordData {
                ttl: 60,
                ..rec("cdn.corp.test.", "ALIAS", "lb.cdn.example.", None)
            },
        ],
        ..ZoneData::default()
    };
    internal.view = 3;
    s.replace_zone(&internal).expect("internal view");
    let run = |name: &str, rtype: RecordType, view: u16| {
        let mut q = Message::new(1, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
        let bytes = q.to_vec().expect("encode");
        let mut buf = [0u8; 4096];
        buf[..bytes.len()].copy_from_slice(&bytes);
        let out = answer_with(&s, view, &mut buf, bytes.len(), Transport::Udp, false);
        (out, buf, bytes.len())
    };
    let a = |out: Outcome, buf: [u8; 4096]| match out {
        Outcome::Respond(n) => Message::from_vec(&buf[..n]).expect("decodes"),
        other => panic!("expected a response, got {other:?}"),
    };
    let (out, buf, _) = run("www.corp.test.", RecordType::A, 3);
    assert!(
        matches!(&a(out, buf).answers[0].data, RData::A(ip) if ip.0.octets() == [10, 0, 0, 10])
    );
    let (out, buf, _) = run("www.corp.test.", RecordType::A, 0);
    assert!(
        matches!(&a(out, buf).answers[0].data, RData::A(ip) if ip.0.octets() == [192, 0, 2, 10])
    );
    // A view index with no zones at all falls back to the default view.
    let (out, buf, _) = run("www.corp.test.", RecordType::A, 9);
    assert_eq!(a(out, buf).answers.len(), 2);

    let (out, buf, len) = run("cdn.corp.test.", RecordType::AAAA, 3);
    let Outcome::Upstream(route @ Route::Alias { view: 3, .. }) = out else {
        panic!("ALIAS owner must route to the resolver, got {out:?}");
    };
    let remote = alias_target(&s, &buf[..len], route).expect("target");
    assert_eq!(remote.target, b"\x02lb\x03cdn\x07example\x00");
    assert_eq!((remote.ttl, remote.negative_ttl), (60, 120));
    // A local target is answered from LMDB under the ALIAS owner's name (no resolver, no loop), with
    // the ALIAS TTL capping the target's.
    let local = magic_dns_core::resolve::Alias {
        target: b"\x03www\x04corp\x04test\x00".to_vec(),
        ..remote.clone()
    };
    let (_, mut buf, len) = run("cdn.corp.test.", RecordType::A, 3);
    let n =
        magic_dns_core::resolve::alias_local(&s, 3, true, &mut buf, len, Transport::Udp, &local)
            .expect("local target");
    let m = Message::from_vec(&buf[..n]).expect("decodes");
    assert!(m.metadata.authoritative);
    assert_eq!(m.answers[0].name.to_ascii(), "cdn.corp.test.");
    assert_eq!(m.answers[0].ttl, 60);
    assert!(matches!(&m.answers[0].data, RData::A(ip) if ip.0.octets() == [10, 0, 0, 10]));
    // Target without AAAA: NODATA with the owner zone's SOA (negative TTL capped by the ALIAS TTL).
    let (_, mut buf, len) = run("cdn.corp.test.", RecordType::AAAA, 3);
    let n =
        magic_dns_core::resolve::alias_local(&s, 3, true, &mut buf, len, Transport::Udp, &local)
            .expect("local target");
    let m = Message::from_vec(&buf[..n]).expect("decodes");
    assert_eq!(m.answers.len(), 0);
    assert_eq!(m.authorities[0].record_type(), RecordType::SOA);
    assert_eq!(m.authorities[0].name.to_ascii(), "corp.test.");
    assert_eq!(m.authorities[0].ttl, 60);
    let (_, mut buf, len) = run("cdn.corp.test.", RecordType::A, 3);
    assert!(
        magic_dns_core::resolve::alias_local(&s, 3, true, &mut buf, len, Transport::Udp, &remote)
            .is_none(),
        "remote targets go to the resolver"
    );
    // A target only in the default view: inherited by an overlay view, never by an isolated one.
    s.replace_zone(&ZoneData {
        zone_id: "01PUBLIC".into(),
        name: "public.test.".into(),
        serial: 1,
        soa: internal.soa.clone(),
        records: vec![rec("www.public.test.", "A", "203.0.113.1", None)],
        ..ZoneData::default()
    })
    .expect("public zone");
    let public = magic_dns_core::resolve::Alias {
        target: b"\x03www\x06public\x04test\x00".to_vec(),
        ..remote.clone()
    };
    for (inherit, local) in [(true, true), (false, false)] {
        let (_, mut buf, len) = run("cdn.corp.test.", RecordType::A, 3);
        let n = magic_dns_core::resolve::alias_local(
            &s,
            3,
            inherit,
            &mut buf,
            len,
            Transport::Udp,
            &public,
        );
        assert_eq!(n.is_some(), local, "inherit = {inherit}");
    }
    // Only the zone holding an ALIAS pays the extra A/AAAA lookups.
    let txn = s.read_txn().expect("txn");
    let apex = magic_dns_core::name::reversed_key_from_text("corp.test.");
    assert!(
        !s.zone_header_in(&txn, 0, &apex)
            .expect("default")
            .may_have_alias()
    );
    assert!(
        s.zone_header_in(&txn, 3, &apex)
            .expect("internal")
            .may_have_alias()
    );
    drop(txn);
    let (out, buf, _) = run("cdn.corp.test.", RecordType::from(65401), 3);
    assert!(
        a(out, buf).answers.is_empty(),
        "the private ALIAS type is never answered"
    );
}

/// Lowercase base32hex without padding (NSEC3 owner labels).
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

/// NSEC3 zone with one opt-out NSEC3 (the apex) and an insecure delegation that has none.
fn nsec3_store(iterations: u16) -> (tempfile::TempDir, Store) {
    use hickory_proto::dnssec::Nsec3HashAlgorithm;
    use magic_dns_core::encode::generic_text;
    let apex = Name::from_ascii("corp.test.").expect("apex");
    let hash = Nsec3HashAlgorithm::SHA1
        .hash(&[], &apex, iterations)
        .expect("hash");
    let [hi, lo] = iterations.to_be_bytes();
    // alg 1, flags 1 (opt-out), iterations, empty salt, next = itself, empty type bitmap.
    let nsec3 = [&[1, 1, hi, lo, 0, 20][..], hash.as_ref()].concat();
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(dir.path(), 16 << 20).expect("open");
    store
        .replace_zone(&ZoneData {
            zone_id: "Z3".into(),
            name: "corp.test.".into(),
            serial: 1,
            soa: SoaData {
                primary_ns: "ns1.corp.test.".into(),
                admin_email: "h@corp.test".into(),
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 120,
            },
            records: vec![
                rec("corp.test.", "NS", "ns1.corp.test.", None),
                rec(
                    "corp.test.",
                    "DNSKEY",
                    &generic_text(&[1, 1, 3, 13, 1, 2]),
                    None,
                ),
                rec(
                    "corp.test.",
                    "NSEC3PARAM",
                    &generic_text(&[1, 0, hi, lo, 0]),
                    None,
                ),
                rec(
                    &format!("{}.corp.test.", base32hex(hash.as_ref())),
                    "NSEC3",
                    &generic_text(&nsec3),
                    None,
                ),
                rec("insecure.corp.test.", "NS", "ns.elsewhere.example.", None),
            ],
            ..ZoneData::default()
        })
        .expect("replace");
    (dir, store)
}

fn ask_do(store: &Store, name: &str, rtype: RecordType) -> Message {
    let mut q = Message::new(1, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    q.set_edns(edns);
    let bytes = q.to_vec().expect("encode");
    let mut buf = vec![0u8; 65_535];
    buf[..bytes.len()].copy_from_slice(&bytes);
    let len = answer(store, &mut buf, bytes.len(), Transport::Tcp).expect("response");
    Message::from_vec(&buf[..len]).expect("decodes")
}

/// Opt-out (RFC 5155 §7.2.7): a delegation without its own NSEC3 still gets the closest provable
/// encloser proof; a zone with more than 150 iterations is served unsigned (RFC 9276).
#[test]
fn nsec3_opt_out_proofs_and_iteration_cap() {
    let has_nsec3 = |m: &Message| {
        m.authorities
            .iter()
            .any(|r| r.record_type() == RecordType::NSEC3)
    };
    let (_d, s) = nsec3_store(0);
    let referral = ask_do(&s, "www.insecure.corp.test.", RecordType::A);
    assert!(
        referral
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::NS)
    );
    assert!(
        has_nsec3(&referral),
        "opt-out proof at the cut: {referral:?}"
    );
    let ds = ask_do(&s, "insecure.corp.test.", RecordType::DS);
    assert!(has_nsec3(&ds), "DS NODATA under opt-out");

    let (_d, s) = nsec3_store(151);
    // Still signed (RRSIGs keep validating); only the costly NSEC3 proofs are left out.
    let txn = s.read_txn().expect("txn");
    let apex = magic_dns_core::name::reversed_key_from_text("corp.test.");
    assert!(s.zone_header(&txn, &apex).expect("zone").signed);
    drop(txn);
    assert!(!has_nsec3(&ask_do(&s, "nope.corp.test.", RecordType::A)));
    assert!(!has_nsec3(&ask_do(
        &s,
        "www.insecure.corp.test.",
        RecordType::A
    )));
}
