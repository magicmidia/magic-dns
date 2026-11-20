//! gRPC/Protobuf contracts generated from `proto/` (single source of truth, ADR-001).

/// Package `magicdns.v1`.
pub mod v1 {
    #![allow(clippy::all, clippy::pedantic, missing_debug_implementations)]
    tonic::include_proto!("magicdns.v1");
}

#[cfg(test)]
mod tests {
    use super::v1::{Record, ZoneSnapshot};
    use prost::Message;

    #[test]
    fn zone_snapshot_roundtrips() {
        let snapshot = ZoneSnapshot {
            name: "example.com.".into(),
            serial: 2_026_112_000,
            records: vec![Record {
                name: "www.example.com.".into(),
                r#type: "A".into(),
                content: "192.0.2.1".into(),
                ttl: 300,
                priority: None,
                ..Default::default()
            }],
            ..Default::default()
        };

        let decoded = ZoneSnapshot::decode(snapshot.encode_to_vec().as_slice()).expect("decode");
        assert_eq!(decoded, snapshot);
    }
}
