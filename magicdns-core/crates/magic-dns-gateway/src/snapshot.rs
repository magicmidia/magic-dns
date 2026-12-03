//! Mapping from the `gw_v1_*` contract views (docs/03 §2.2) to the proto messages, and delta
//! computation between two published revisions.

use std::collections::BTreeSet;

use magic_dns_proto::v1::{Record, Soa, TransferConfig, ZoneDelta, ZoneSnapshot};
use serde::Deserialize;

/// `zone_revisions.snapshot` JSON as written by `PublishZoneAction`.
#[derive(Debug, Deserialize)]
pub struct SnapshotJson {
    pub soa: SoaJson,
    pub records: Vec<RecordJson>,
    /// `native` | `forward` | `stub` (docs/09); absent in revisions published before Onda 5.
    #[serde(rename = "type", default = "native")]
    pub kind: String,
    #[serde(default)]
    pub forwarders: Vec<String>,
    /// DNSSEC settings (docs/12 §2); absent or `enabled = false` = unsigned.
    #[serde(default)]
    pub dnssec: Option<DnssecJson>,
    /// Native zones: who may transfer and who gets NOTIFY (docs/12 §4).
    #[serde(default)]
    pub transfer: Option<TransferJson>,
    /// Slave zones: TSIG key name for the masters.
    #[serde(default)]
    pub tsig_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DnssecJson {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "nsec3")]
    pub denial: String,
}

fn nsec3() -> String {
    "nsec3".into()
}

#[derive(Debug, Default, Deserialize)]
pub struct TransferJson {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub also_notify: Vec<String>,
    #[serde(default)]
    pub tsig_key: Option<String>,
}

impl SnapshotJson {
    /// The zone is DNSSEC-signed by the gateway.
    #[must_use]
    pub fn signed(&self) -> bool {
        self.dnssec.as_ref().is_some_and(|d| d.enabled)
    }

    /// TSIG key name used by this zone's transfers/NOTIFY (native) or towards its masters (slave).
    #[must_use]
    pub fn tsig_name(&self) -> Option<&str> {
        self.transfer
            .as_ref()
            .and_then(|t| t.tsig_key.as_deref())
            .or(self.tsig_key.as_deref())
            .filter(|n| !n.is_empty())
    }

    fn transfer_proto(&self) -> Option<TransferConfig> {
        self.transfer.as_ref().map(|t| TransferConfig {
            allow: t.allow.clone(),
            also_notify: t.also_notify.clone(),
        })
    }
}

fn native() -> String {
    "native".into()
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct RecordJson {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u32>,
}

impl SoaJson {
    fn to_proto(&self, serial: u64) -> Soa {
        Soa {
            primary_ns: self.primary_ns.clone(),
            admin_email: self.admin_email.clone(),
            serial,
            refresh: self.refresh,
            retry: self.retry,
            expire: self.expire,
            minimum: self.minimum,
        }
    }
}

impl RecordJson {
    fn to_proto(&self) -> Record {
        Record {
            name: self.name.clone(),
            r#type: self.rtype.clone(),
            content: self.content.clone(),
            ttl: self.ttl,
            priority: self.priority,
            rdata: Vec::new(),
        }
    }
}

/// Builds the proto snapshot from one `gw_v1_zone_snapshot` row (TSIG and signatures are added by
/// the caller, which has database access: see `services`).
///
/// # Errors
/// Snapshot JSON that does not match the v1 contract.
pub fn to_proto(
    zone_id: String,
    view_id: String,
    name: String,
    serial: i64,
    snapshot: serde_json::Value,
) -> Result<(ZoneSnapshot, SnapshotJson), serde_json::Error> {
    let s: SnapshotJson = serde_json::from_value(snapshot)?;
    let serial = u64::try_from(serial).unwrap_or_default();
    let proto = ZoneSnapshot {
        zone_id,
        view_id,
        name,
        serial,
        soa: Some(s.soa.to_proto(serial)),
        records: s.records.iter().map(RecordJson::to_proto).collect(),
        r#type: s.kind.clone(),
        forwarders: s.forwarders.clone(),
        transfer: s.transfer_proto(),
        tsig: None,
        update: None,
    };
    Ok((proto, s))
}

/// Delta from `before` (serial `from`, `None` for a brand-new zone) to `after` (serial `to`).
///
/// # Errors
/// Snapshot JSON that does not match the v1 contract.
pub fn delta(
    zone_id: &str,
    name: &str,
    from: u64,
    before: Option<serde_json::Value>,
    to: u64,
    after: serde_json::Value,
) -> Result<ZoneDelta, serde_json::Error> {
    let after: SnapshotJson = serde_json::from_value(after)?;
    let before: Option<SnapshotJson> = before.map(serde_json::from_value).transpose()?;
    // Signed zones travel only as snapshots (new signatures, NSEC/NSEC3 chain), and so does the
    // revision that turns signing off: a delta would leave the generated DNSKEY/RRSIG/NSEC* behind.
    if after.signed() || before.as_ref().is_some_and(SnapshotJson::signed) {
        return Ok(ZoneDelta {
            zone_id: zone_id.to_owned(),
            name: name.to_owned(),
            from_serial: from,
            to_serial: to,
            soa: Some(after.soa.to_proto(to)),
            r#type: after.kind.clone(),
            snapshot_required: true,
            ..ZoneDelta::default()
        });
    }
    let old: BTreeSet<RecordJson> = before
        .map(|b| b.records.into_iter().collect())
        .unwrap_or_default();
    let new: BTreeSet<RecordJson> = after.records.iter().cloned().collect();
    Ok(ZoneDelta {
        zone_id: zone_id.to_owned(),
        name: name.to_owned(),
        from_serial: from,
        to_serial: to,
        soa: Some(after.soa.to_proto(to)),
        added: new.difference(&old).map(RecordJson::to_proto).collect(),
        removed: old.difference(&new).map(RecordJson::to_proto).collect(),
        deleted: false,
        r#type: after.kind.clone(),
        forwarders: after.forwarders.clone(),
        transfer: after.transfer_proto(),
        tsig: None,
        snapshot_required: false,
        update: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(records: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "soa": {"primary_ns": "ns1.corp.test.", "admin_email": "h@corp.test", "serial": 1,
                    "refresh": 3600, "retry": 600, "expire": 1_209_600, "minimum": 300},
            "records": records
        })
    }

    #[test]
    fn maps_the_published_snapshot_shape() {
        let json = snap(&serde_json::json!([
            {"name": "corp.test.", "type": "MX", "content": "mail.corp.test.", "ttl": 300, "priority": 10}
        ]));
        let z = to_proto(
            "Z".into(),
            "V".into(),
            "corp.test.".into(),
            2_026_112_001,
            json,
        )
        .expect("maps")
        .0;
        assert_eq!(z.serial, 2_026_112_001);
        assert_eq!(z.records[0].priority, Some(10));
        assert_eq!(z.soa.expect("soa").minimum, 300);
    }

    #[test]
    fn delta_reports_added_removed_and_ttl_changes() {
        let before = snap(&serde_json::json!([
            {"name": "a.corp.test.", "type": "A", "content": "192.0.2.1", "ttl": 300, "priority": null},
            {"name": "b.corp.test.", "type": "A", "content": "192.0.2.2", "ttl": 300, "priority": null}
        ]));
        let after = snap(&serde_json::json!([
            {"name": "a.corp.test.", "type": "A", "content": "192.0.2.1", "ttl": 60, "priority": null},
            {"name": "c.corp.test.", "type": "A", "content": "192.0.2.3", "ttl": 300, "priority": null}
        ]));
        let d = delta("Z", "corp.test.", 1, Some(before), 2, after).expect("delta");
        assert_eq!(d.added.len(), 2); // c added, a re-added with the new TTL
        assert_eq!(d.removed.len(), 2); // b removed, a with the old TTL removed
        assert_eq!((d.from_serial, d.to_serial), (1, 2));
        assert!(!d.snapshot_required);

        // Turning DNSSEC off must not leave the generated records behind: snapshot, not delta.
        let mut signed = snap(&serde_json::json!([]));
        signed["dnssec"] = serde_json::json!({"enabled": true, "denial": "nsec3"});
        let d = delta(
            "Z",
            "corp.test.",
            2,
            Some(signed),
            3,
            snap(&serde_json::json!([])),
        )
        .expect("delta");
        assert!(d.snapshot_required);
    }
}
