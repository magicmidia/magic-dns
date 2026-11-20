//! Gateway mapping of `zone_revisions.snapshot` JSON to the proto snapshot and to deltas: arbitrary
//! JSON from the contract views must map or fail cleanly.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../magicdns-core/crates/magic-dns-gateway/src/snapshot.rs"]
#[allow(dead_code)]
mod snapshot;

fuzz_target!(|data: &[u8]| {
    // Two documents (before / after) separated by a NUL byte; one alone is a new zone.
    let mut parts = data.splitn(2, |b| *b == 0);
    let (Some(first), second) = (parts.next(), parts.next()) else {
        return;
    };
    let Ok(after) = serde_json::from_slice::<serde_json::Value>(first) else {
        return;
    };
    let before = second.and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
    if let Ok((proto, json)) = snapshot::to_proto(
        "Z".into(),
        "V".into(),
        "corp.test.".into(),
        i64::from(data.len() as u32) - 7,
        after.clone(),
    ) {
        assert_eq!(proto.records.len(), json.records.len());
        let _ = json.signed();
        let _ = json.tsig_name();
    }
    let _ = snapshot::delta("Z", "corp.test.", 1, before, 2, after);
});
