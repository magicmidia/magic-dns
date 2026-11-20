//! Mapping from the `gw_v1_*` contract views (docs/03 §2.2) to the proto messages.

use magic_dns_proto::v1::{Record, Soa, ZoneSnapshot};
use serde::Deserialize;

/// `zone_revisions.snapshot` JSON as written by `PublishZoneAction`.
#[derive(Debug, Deserialize)]
pub struct SnapshotJson {
    pub soa: SoaJson,
    pub records: Vec<RecordJson>,
}

#[derive(Debug, Deserialize)]
pub struct SoaJson {
    pub primary_ns: String,
    pub admin_email: String,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Deserialize)]
pub struct RecordJson {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u32>,
}

/// Builds the proto snapshot from one `gw_v1_zone_snapshot` row.
///
/// # Errors
/// Snapshot JSON that does not match the v1 contract.
pub fn to_proto(
    zone_id: String,
    view_id: String,
    name: String,
    serial: i64,
    snapshot: serde_json::Value,
) -> Result<ZoneSnapshot, serde_json::Error> {
    let s: SnapshotJson = serde_json::from_value(snapshot)?;
    let serial = u64::try_from(serial).unwrap_or_default();
    Ok(ZoneSnapshot {
        zone_id,
        view_id,
        name,
        serial,
        soa: Some(Soa {
            primary_ns: s.soa.primary_ns,
            admin_email: s.soa.admin_email,
            serial,
            refresh: s.soa.refresh,
            retry: s.soa.retry,
            expire: s.soa.expire,
            minimum: s.soa.minimum,
        }),
        records: s
            .records
            .into_iter()
            .map(|r| Record {
                name: r.name,
                r#type: r.rtype,
                content: r.content,
                ttl: r.ttl,
                priority: r.priority,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_the_published_snapshot_shape() {
        let json = serde_json::json!({
            "soa": {"primary_ns": "ns1.corp.test.", "admin_email": "h@corp.test", "serial": 2_026_112_001_u64,
                    "refresh": 3600, "retry": 600, "expire": 1_209_600, "minimum": 300},
            "records": [{"name": "corp.test.", "type": "MX", "content": "mail.corp.test.", "ttl": 300, "priority": 10}]
        });
        let z = to_proto(
            "Z".into(),
            "V".into(),
            "corp.test.".into(),
            2_026_112_001,
            json,
        )
        .expect("maps");
        assert_eq!(z.serial, 2_026_112_001);
        assert_eq!(z.records[0].priority, Some(10));
        assert_eq!(z.soa.expect("soa").minimum, 300);
    }
}
