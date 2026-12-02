//! IXFR journal kept by the store (docs/16 A2): snapshot diffs, deltas, pruning, strict IXFR.
#![allow(clippy::expect_used)] // test helpers

use magic_dns_core::store::{DeltaData, DeltaOutcome, RecordData, SoaData, Store, ZoneData};

fn rec(name: &str, content: &str) -> RecordData {
    RecordData {
        name: name.into(),
        rtype: "A".into(),
        content: content.into(),
        ttl: 300,
        priority: None,
    }
}

fn soa() -> SoaData {
    SoaData {
        primary_ns: "ns.j.test.".into(),
        admin_email: "h@j.test".into(),
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 60,
    }
}

fn zone(serial: u32, records: Vec<RecordData>) -> ZoneData {
    ZoneData {
        zone_id: "J".into(),
        name: "j.test.".into(),
        serial,
        soa: soa(),
        records,
        ..ZoneData::default()
    }
}

fn delta(from: u32, to: u32, added: Vec<RecordData>, removed: Vec<RecordData>) -> DeltaData {
    DeltaData {
        zone_id: "J".into(),
        from_serial: from,
        to_serial: to,
        soa: soa(),
        added,
        removed,
        kind: magic_dns_core::store::ZoneKind::Native,
        forwarders: Vec::new(),
        transfer: magic_dns_core::store::TransferData::default(),
        tsig: None,
    }
}

#[test]
fn journal_records_revisions_and_prunes_them() {
    let dir = tempfile::tempdir().expect("dir");
    let s = Store::open(dir.path(), 16 << 20)
        .expect("open")
        .with_journal_limits(2, 1 << 20);
    let chain = |from, to| s.journal_chain("J", 0, from, to).expect("read");

    s.replace_zone(&zone(1, vec![rec("a.j.test.", "192.0.2.1")]))
        .expect("1");
    assert_eq!(chain(1, 1), Some(Vec::new()));
    // Snapshot over an existing zone: the diff, SOAs framing it.
    s.replace_zone(&zone(2, vec![rec("a.j.test.", "192.0.2.2")]))
        .expect("2");
    let c = chain(1, 2).expect("1 → 2");
    assert_eq!((c.len(), c[0].removed.len(), c[0].added.len()), (1, 1, 1));
    assert_eq!(c[0].added[0].rdata, [192, 0, 2, 2]);
    assert_eq!(c[0].added[0].owner, b"test\0j\0a\0");

    assert_eq!(
        s.apply_delta(&delta(
            2,
            3,
            vec![rec("b.j.test.", "192.0.2.3")],
            Vec::new()
        ))
        .expect("3"),
        DeltaOutcome::Applied
    );
    assert_eq!(chain(1, 3).map(|c| c.len()), Some(2));
    s.apply_delta(&delta(
        3,
        4,
        Vec::new(),
        vec![rec("b.j.test.", "192.0.2.3")],
    ))
    .expect("4");
    assert_eq!(chain(1, 4), None, "two revisions kept: 1 → 2 pruned");
    assert_eq!(chain(2, 4).map(|c| c.len()), Some(2));

    // Strict IXFR: removing a record that is not there changes nothing.
    let bad = delta(4, 5, Vec::new(), vec![rec("zz.j.test.", "192.0.2.9")]);
    assert_eq!(s.apply_ixfr(&[bad]).expect("ixfr"), DeltaOutcome::Mismatch);
    assert_eq!(chain(2, 4).map(|c| c.len()), Some(2), "serial still 4");
    let good = delta(4, 5, vec![rec("c.j.test.", "192.0.2.5")], Vec::new());
    assert_eq!(s.apply_ixfr(&[good]).expect("ixfr"), DeltaOutcome::Applied);
    assert!(chain(3, 5).is_some());

    s.delete_zone("J").expect("delete");
    assert_eq!(chain(3, 5), None, "journal goes with the zone");

    // A diff over the byte cap clears the zone's journal.
    let dir = tempfile::tempdir().expect("dir");
    let small = Store::open(dir.path(), 16 << 20)
        .expect("open")
        .with_journal_limits(50, 64);
    small.replace_zone(&zone(1, Vec::new())).expect("1");
    let many = (0..20)
        .map(|i| rec(&format!("h{i}.j.test."), "192.0.2.1"))
        .collect();
    small.replace_zone(&zone(2, many)).expect("2");
    assert_eq!(small.journal_chain("J", 0, 1, 2).expect("read"), None);
}
