//! Edge cases from the Onda 2 review: zone-scoped keys, truncation, EDNS versions, ANY, odd names,
//! and a deterministic mutation fuzz of the network-facing parser (must never panic).
#![allow(clippy::expect_used, clippy::cast_possible_truncation)] // test helpers

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use magic_dns_core::resolve::{Transport, answer};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};

fn zone(id: &str, name: &str, records: Vec<RecordData>) -> ZoneData {
    ZoneData {
        zone_id: id.into(),
        name: name.into(),
        serial: 1,
        soa: SoaData {
            primary_ns: format!("ns1.{name}"),
            admin_email: format!("hostmaster@{}", name.trim_end_matches('.')),
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
        },
        records,
        kind: ZoneKind::Native,
        forwarders: vec![],
        transfer: magic_dns_core::store::TransferData::default(),
        tsig: None,
        view: 0,
    }
}

fn rec(name: &str, rtype: &str, content: &str) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: rtype.into(),
        content: content.into(),
        ttl: 300,
        priority: None,
    }
}

fn query(name: &str, rtype: RecordType, edns: Option<Edns>) -> Vec<u8> {
    let mut q = Message::new(7, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(Name::from_ascii(name).expect("name"), rtype));
    if let Some(e) = edns {
        q.set_edns(e);
    }
    q.to_vec().expect("encode")
}

fn run(store: &Store, bytes: &[u8], transport: Transport) -> Message {
    let mut buf = vec![0u8; 65535];
    buf[..bytes.len()].copy_from_slice(bytes);
    let len = answer(store, &mut buf, bytes.len(), transport).expect("answered");
    Message::from_vec(&buf[..len]).expect("decodes")
}

fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(dir.path(), 32 << 20).expect("open");
    (dir, store)
}

#[test]
fn parent_and_child_zones_coexist_and_delete_independently() {
    let (_d, s) = open();
    s.replace_zone(&zone(
        "P",
        "corp.test.",
        vec![
            rec("sub.corp.test.", "NS", "ns.sub.corp.test."),
            rec("ns.sub.corp.test.", "A", "192.0.2.1"),
            rec("www.corp.test.", "A", "192.0.2.80"),
        ],
    ))
    .expect("parent");
    s.replace_zone(&zone(
        "C",
        "sub.corp.test.",
        vec![
            rec("sub.corp.test.", "NS", "ns.sub.corp.test."),
            rec("host.sub.corp.test.", "A", "192.0.2.2"),
        ],
    ))
    .expect("child");

    // Child is the closest enclosing zone: authoritative answer, not a referral.
    let r = run(
        &s,
        &query("host.sub.corp.test.", RecordType::A, None),
        Transport::Udp,
    );
    assert!(r.metadata.authoritative);
    assert_eq!(r.answers.len(), 1);

    // Deleting the parent keeps the child intact (and vice versa).
    assert!(s.delete_zone("P").expect("delete"));
    assert_eq!(
        run(
            &s,
            &query("host.sub.corp.test.", RecordType::A, None),
            Transport::Udp
        )
        .answers
        .len(),
        1
    );
    assert_eq!(
        run(
            &s,
            &query("www.corp.test.", RecordType::A, None),
            Transport::Udp
        )
        .metadata
        .response_code,
        ResponseCode::Refused
    );
}

#[test]
fn oversized_udp_answer_is_truncated_and_tcp_is_not() {
    let (_d, s) = open();
    let many: Vec<RecordData> = (0..80)
        .map(|i| rec("big.corp.test.", "A", &format!("10.0.0.{i}")))
        .collect();
    s.replace_zone(&zone("Z", "corp.test.", many))
        .expect("zone");

    let udp = run(
        &s,
        &query("big.corp.test.", RecordType::A, None),
        Transport::Udp,
    );
    assert!(udp.metadata.truncation);
    assert_eq!(udp.answers.len(), 0, "no partial RRset over UDP");

    let edns = run(
        &s,
        &query("big.corp.test.", RecordType::A, Some(Edns::new())),
        Transport::Udp,
    );
    assert!(edns.metadata.truncation || edns.answers.len() == 80);
    assert!(edns.edns.is_some(), "OPT survives truncation");

    let tcp = run(
        &s,
        &query("big.corp.test.", RecordType::A, None),
        Transport::Tcp,
    );
    assert!(!tcp.metadata.truncation);
    assert_eq!(tcp.answers.len(), 80);
}

#[test]
fn edns_version_any_and_nul_labels() {
    let (_d, s) = open();
    s.replace_zone(&zone(
        "Z",
        "corp.test.",
        vec![rec("www.corp.test.", "A", "192.0.2.1")],
    ))
    .expect("zone");

    let mut v1 = Edns::new();
    v1.set_version(1);
    let bad = run(
        &s,
        &query("www.corp.test.", RecordType::A, Some(v1)),
        Transport::Udp,
    );
    // Extended RCODE 16 is both BADVERS (EDNS) and BADSIG (TSIG) in the IANA registry.
    assert_eq!(u16::from(bad.metadata.response_code), 16);

    let any = run(
        &s,
        &query("www.corp.test.", RecordType::ANY, None),
        Transport::Udp,
    );
    assert_eq!(any.answers.len(), 1);
    assert_eq!(any.answers[0].record_type(), RecordType::HINFO);

    // "a\0b.corp.test" must not alias "b.a.corp.test".
    let mut bytes = query("aXb.corp.test.", RecordType::A, None);
    let pos = bytes.windows(3).position(|w| w == b"aXb").expect("label");
    bytes[pos + 1] = 0;
    assert_eq!(
        run(&s, &bytes, Transport::Udp).metadata.response_code,
        ResponseCode::Refused
    );
}

#[test]
fn mutation_fuzz_never_panics() {
    let (_d, s) = open();
    s.replace_zone(&zone(
        "Z",
        "corp.test.",
        vec![rec("www.corp.test.", "A", "192.0.2.1")],
    ))
    .expect("zone");
    let seed = query("www.corp.test.", RecordType::A, Some(Edns::new()));

    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let mut pkt = seed.clone();
        for _ in 0..=(next() % 6) {
            let i = (next() as usize) % pkt.len();
            pkt[i] = next() as u8;
        }
        let len = (next() as usize) % (pkt.len() + 1);
        let mut buf = vec![0u8; 4096];
        buf[..len].copy_from_slice(&pkt[..len]);
        if let Some(out) = answer(&s, &mut buf, len, Transport::Udp) {
            assert!(out <= buf.len());
        }
    }
}

#[test]
fn deltas_apply_in_order_and_detect_gaps() {
    use magic_dns_core::store::{DeltaData, DeltaOutcome};
    let (_d, s) = open();
    s.replace_zone(&zone(
        "Z",
        "corp.test.",
        vec![rec("www.corp.test.", "A", "192.0.2.1")],
    ))
    .expect("zone");
    let soa = zone("Z", "corp.test.", vec![]).soa;
    let delta = |from, to, added: Vec<RecordData>, removed: Vec<RecordData>| DeltaData {
        zone_id: "Z".into(),
        from_serial: from,
        to_serial: to,
        soa: soa.clone(),
        added,
        removed,
        kind: ZoneKind::Native,
        forwarders: vec![],
        transfer: magic_dns_core::store::TransferData::default(),
        tsig: None,
    };

    let d1 = delta(
        1,
        2,
        vec![
            rec("www.corp.test.", "A", "192.0.2.2"),
            rec("api.corp.test.", "A", "192.0.2.3"),
        ],
        vec![rec("www.corp.test.", "A", "192.0.2.1")],
    );
    assert_eq!(s.apply_delta(&d1).expect("apply"), DeltaOutcome::Applied);
    let www = run(
        &s,
        &query("www.corp.test.", RecordType::A, None),
        Transport::Udp,
    );
    assert_eq!(www.answers.len(), 1);
    assert!(
        matches!(&www.answers[0].data, hickory_proto::rr::RData::A(a) if a.0.octets() == [192, 0, 2, 2])
    );
    assert_eq!(
        run(
            &s,
            &query("api.corp.test.", RecordType::A, None),
            Transport::Udp
        )
        .answers
        .len(),
        1
    );
    assert_eq!(s.zone_serials().expect("serials")[0].1, 2);

    // Replay is idempotent; a gap is reported, not applied.
    assert_eq!(s.apply_delta(&d1).expect("replay"), DeltaOutcome::Applied);
    assert_eq!(
        s.apply_delta(&delta(5, 6, vec![], vec![])).expect("gap"),
        DeltaOutcome::Stale { local_serial: 2 }
    );
    let mut unknown = delta(1, 2, vec![], vec![]);
    unknown.zone_id = "OTHER".into();
    assert_eq!(
        s.apply_delta(&unknown).expect("unknown"),
        DeltaOutcome::UnknownZone
    );

    // Removing the last record of a name makes it NXDOMAIN.
    assert_eq!(
        s.apply_delta(&delta(
            2,
            3,
            vec![],
            vec![rec("api.corp.test.", "A", "192.0.2.3")]
        ))
        .expect("rm"),
        DeltaOutcome::Applied
    );
    assert_eq!(
        run(
            &s,
            &query("api.corp.test.", RecordType::A, None),
            Transport::Udp
        )
        .metadata
        .response_code,
        ResponseCode::NXDomain
    );
}
