//! Catalog zones (RFC 9432 §7, docs/16 A11): stored like native zones, answered only to transfer peers.
#![allow(clippy::expect_used)] // test helpers

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use magic_dns_core::resolve::{Outcome, Transport, answer_in};
use magic_dns_core::store::{RecordData, Store, TransferData, ZoneData, ZoneKind};

#[test]
fn catalog_zone_answers_only_its_transfer_peers() {
    assert_eq!(ZoneKind::parse("catalog"), ZoneKind::Catalog);
    let dir = tempfile::tempdir().expect("dir");
    let store = Store::open(dir.path(), 16 << 20).expect("open");
    store
        .replace_zone(&ZoneData {
            zone_id: "C".into(),
            name: "catalog.invalid.".into(),
            serial: 1,
            kind: ZoneKind::Catalog,
            records: vec![RecordData {
                name: "version.catalog.invalid.".into(),
                rtype: "TXT".into(),
                content: "2".into(),
                ttl: 0,
                priority: None,
            }],
            transfer: TransferData {
                allow: vec!["192.0.2.0/24".into()],
                ..TransferData::default()
            },
            ..ZoneData::default()
        })
        .expect("zone");
    let ask = |peer: bool| {
        let mut q = Message::new(3, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("version.catalog.invalid.").expect("name"),
            RecordType::TXT,
        ));
        let bytes = q.to_vec().expect("encode");
        let mut buf = [0u8; 512];
        buf[..bytes.len()].copy_from_slice(&bytes);
        let Outcome::Respond(n) = answer_in(
            &store,
            0,
            true,
            &mut buf,
            bytes.len(),
            Transport::Udp,
            false,
            true,
            &|h| !h.xfr_allow.is_empty() && peer,
        ) else {
            panic!("local answer expected");
        };
        Message::from_vec(&buf[..n]).expect("decode")
    };
    assert_eq!(ask(false).metadata.response_code, ResponseCode::Refused);
    let r = ask(true);
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(r.answers.len(), 1);
}
