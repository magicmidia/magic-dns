//! Authoritative hot path (`answer_with`) on a small fixed store: any query, any view, both transports.
//! Every response must fit the buffer and decode with hickory-proto (differential check, ADR-009).
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use magic_dns_core::encode::generic_text;
use magic_dns_core::resolve::{
    Outcome, Route, Transport, alias_local, alias_target, answer_with, upstream,
};
use magic_dns_core::store::{RecordData, SoaData, Store, ZoneData, ZoneKind};

fn rec(name: &str, rtype: &str, content: &str) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: rtype.into(),
        content: content.into(),
        ttl: 300,
        priority: (rtype == "MX" || rtype == "SRV").then_some(10),
    }
}

fn zone(id: &str, name: &str, view: u16, kind: ZoneKind, records: Vec<RecordData>) -> ZoneData {
    ZoneData {
        zone_id: id.into(),
        name: name.into(),
        serial: 7,
        soa: SoaData {
            primary_ns: format!("ns1.{name}"),
            admin_email: format!("h@{name}"),
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 120,
        },
        records,
        kind,
        forwarders: vec!["192.0.2.1".into()],
        view,
        ..ZoneData::default()
    }
}

/// Unsigned zone with the usual shapes, a fake-signed NSEC zone and a fake-signed NSEC3 zone
/// (DNSKEY in RFC 3597 form marks them signed; signatures are opaque bytes to the node), a view
/// overlay with an ALIAS, and a forward zone.
fn store() -> &'static Store {
    static STORE: OnceLock<(tempfile::TempDir, Store)> = OnceLock::new();
    &STORE
        .get_or_init(|| {
            let dir = tempfile::tempdir().expect("dir");
            let store = Store::open(dir.path(), 64 << 20).expect("store");
            let sig = |covered: u16| {
                let mut r = covered.to_be_bytes().to_vec();
                r.extend_from_slice(&[13, 2, 0, 0, 1, 44, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
                r.extend_from_slice(b"\x04corp\x04test\x00sig");
                generic_text(&r)
            };
            let common = |apex: &str| {
                vec![
                    rec(apex, "NS", &format!("ns1.{apex}")),
                    rec(&format!("ns1.{apex}"), "A", "192.0.2.53"),
                    rec(&format!("www.{apex}"), "A", "192.0.2.10"),
                    rec(&format!("www.{apex}"), "AAAA", "2001:db8::10"),
                    rec(&format!("alias.{apex}"), "CNAME", &format!("www.{apex}")),
                    rec(apex, "MX", &format!("mail.{apex}")),
                    rec(&format!("txt.a.b.{apex}"), "TXT", &"x".repeat(600)),
                    rec(&format!("sub.{apex}"), "NS", &format!("ns.sub.{apex}")),
                    rec(&format!("ns.sub.{apex}"), "A", "192.0.2.99"),
                    // Wildcards (docs/16 A1): A, CNAME, and one shadowed by an existing name.
                    rec(&format!("*.w.{apex}"), "A", "192.0.2.77"),
                    rec(&format!("*.cn.{apex}"), "CNAME", &format!("www.{apex}")),
                    rec(&format!("*.{apex}"), "TXT", "wild"),
                    rec(&format!("sec.{apex}"), "NS", "ns.elsewhere.example."),
                    rec(&format!("sec.{apex}"), "DS", "60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"),
                ]
            };
            // ECDSA P-256 sized public key: hickory checks nothing more when decoding.
            let dnskey = generic_text(&[&[1u8, 1, 3, 13][..], &[7u8; 64]].concat());
            let mut plain = common("corp.test.");
            plain.push(rec("big.corp.test.", "TXT", &"y".repeat(3000)));
            for i in 0..40 {
                plain.push(rec("many.corp.test.", "A", &format!("192.0.2.{i}")));
            }
            let mut nsec = common("nsec.test.");
            nsec.push(rec("nsec.test.", "DNSKEY", &dnskey));
            for (owner, next) in [("nsec.test.", "alias.nsec.test."), ("www.nsec.test.", "nsec.test.")] {
                let mut rd = magic_dns_core::encode::name_wire(next).expect("next");
                rd.extend_from_slice(&[0, 6, 0x62, 0, 0, 0x08, 0, 3]);
                nsec.push(rec(owner, "NSEC", &generic_text(&rd)));
            }
            for (owner, covered) in [("nsec.test.", 6), ("www.nsec.test.", 1), ("www.nsec.test.", 47), ("*.w.nsec.test.", 1)] {
                nsec.push(rec(owner, "RRSIG", &sig(covered)));
            }
            let mut nsec3 = common("nsec3.test.");
            nsec3.push(rec("nsec3.test.", "DNSKEY", &dnskey));
            nsec3.push(rec("nsec3.test.", "NSEC3PARAM", &generic_text(&[1, 0, 0, 5, 2, 0xAB, 0xCD])));
            for label in ["0123456789abcdefghijklmnopqrstuv", "8ab0000000000000000000000000000g", "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"] {
                let mut rd = vec![1, 1, 0, 5, 2, 0xAB, 0xCD, 20];
                rd.extend_from_slice(&[0x5A; 20]);
                rd.extend_from_slice(&[0, 1, 0x40]);
                nsec3.push(rec(&format!("{label}.nsec3.test."), "NSEC3", &generic_text(&rd)));
                nsec3.push(rec(&format!("{label}.nsec3.test."), "RRSIG", &sig(50)));
            }
            let view = vec![
                rec("www.corp.test.", "A", "10.0.0.10"),
                rec("cdn.corp.test.", "ALIAS", "www.corp.test."),
                rec("far.corp.test.", "ALIAS", "lb.cdn.example."),
                rec("*.al.corp.test.", "ALIAS", "www.corp.test."),
            ];
            for z in [
                zone("Z1", "corp.test.", 0, ZoneKind::Native, plain),
                zone("Z2", "nsec.test.", 0, ZoneKind::Native, nsec),
                zone("Z3", "nsec3.test.", 0, ZoneKind::Slave, nsec3),
                zone("Z4", "corp.test.", 1, ZoneKind::Native, view),
                zone("Z5", "fwd.test.", 0, ZoneKind::Forward, Vec::new()),
                zone("Z6", "stub.corp.test.", 1, ZoneKind::Stub, Vec::new()),
            ] {
                store.replace_zone(&z).expect("zone");
            }
            (dir, store)
        })
        .1
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, query)) = data.split_first() else {
        return;
    };
    let store = store();
    let (transport, size) = if flags & 1 == 0 {
        (Transport::Udp, 4096)
    } else {
        (Transport::Tcp, 65_535)
    };
    if query.len() > size {
        return;
    }
    let view = u16::from(flags >> 1 & 3);
    let recursion = flags & 8 != 0;
    let mut buf = vec![0u8; size];
    buf[..query.len()].copy_from_slice(query);
    let n = match answer_with(store, view, &mut buf, query.len(), transport, recursion) {
        Outcome::Respond(n) => n,
        Outcome::Drop => return,
        Outcome::Upstream(route @ Route::Alias { .. }) => {
            let alias = alias_target(store, query, route).expect("ALIAS route without its ALIAS");
            match alias_local(store, view, true, &mut buf, query.len(), transport, &alias) {
                Some(n) => n,
                None => return,
            }
        }
        Outcome::Upstream(route) => {
            assert!(recursion, "upstream route without recursion: {route:?}");
            let _ = upstream(store, query, route);
            return;
        }
    };
    assert!(n >= 12 && n <= size, "response length {n}");
    match magic_dns_core::wire::parse_query(query) {
        // Header-only FORMERR.
        Err(_) => assert_eq!(n, 12),
        Ok(parsed) if transport == Transport::Udp => {
            let limit = parsed
                .meta()
                .edns
                .map_or(512, |e| usize::from(e.udp_size.min(1232)));
            // Error responses echo the question (+ OPT) whatever the limit.
            assert!(
                n <= limit.max(parsed.question_end + 11),
                "UDP response {n} over {limit}"
            );
        }
        Ok(_) => {}
    }
    if let Err(e) = hickory_proto::op::Message::from_vec(&buf[..n]) {
        panic!("our response does not decode: {e}");
    }
});
