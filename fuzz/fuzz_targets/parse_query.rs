//! Wire parser of the hot path: any datagram must parse or fail cleanly, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = magic_dns_core::wire::parse_query(data) {
        let meta = q.meta();
        assert!(q.qname.len() <= 255);
        assert!(meta.edns.is_none_or(|e| e.udp_size >= 512));
    }
});
