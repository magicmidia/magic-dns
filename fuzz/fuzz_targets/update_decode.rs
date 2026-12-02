//! RFC 2136 UPDATE decoder of the node (docs/16 A3): any message hickory-proto decodes must convert
//! to prerequisites/operations or be rejected, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../magicdns-server/src/update/convert.rs"]
#[allow(dead_code)]
mod convert;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = hickory_proto::op::Message::from_vec(data) else {
        return;
    };
    if let Some(prerequisites) = convert::prerequisites(&m.answers) {
        assert!(prerequisites.len() <= m.answers.len());
    }
    for r in &m.authorities {
        if let Some(op) = convert::op(r) {
            assert!(op.record.is_some());
        }
    }
});
