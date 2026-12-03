//! Data the gateway adds to what it serves (docs/12, docs/16 B11/P1): DNSSEC signatures, TSIG secrets, UPDATE
//! grants and TLS certificates, all read from contract views and decrypted with the shared KEK.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use magic_dns_proto::v1::{
    Record as ProtoRecord, TsigKey, UpdateConfig, UpdateGrant, ZoneSnapshot,
};

use crate::db::{self, Db, on_db};
use crate::dnssec::{self, Denial, KeyMaterial, Policy, Private, ZoneKeys};
use crate::pkcs11::Hsm;
use crate::secrets::Kek;
use crate::snapshot::SnapshotJson;

/// TSIG key by name (`gw_v1_tsig_keys`), secret decrypted.
///
/// # Errors
/// Database errors, a missing KEK or a secret that does not decrypt.
pub async fn tsig(db: &Db, kek: Option<&Kek>, name: &str) -> anyhow::Result<Option<TsigKey>> {
    let sql = db.sql(
        "SELECT key_id, name, algorithm, secret FROM gw_v1_tsig_keys WHERE lower(name) = lower($1)",
    );
    let row: Option<[String; 4]> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(name).fetch_optional(pool).await? {
            Some(r) => Some([
                db::text(&r, 0)?.unwrap_or_default(),
                db::text(&r, 1)?.unwrap_or_default(),
                db::text(&r, 2)?.unwrap_or_default(),
                db::text(&r, 3)?.unwrap_or_default(),
            ]),
            None => None,
        }
    });
    let Some([key_id, name, algorithm, secret]) = row else {
        // Fail closed: serving the zone without its key would open transfers to IP checks alone.
        anyhow::bail!("zone references an unknown TSIG key {name}");
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot read TSIG keys")
    })?;
    let secret = kek.decrypt(&secret, &format!("tsig:{key_id}"))?;
    Ok(Some(TsigKey {
        name,
        algorithm,
        secret,
    }))
}

/// RFC 2136 grants of a zone (`gw_v1_zone_update_grants`, P1); empty = the zone refuses UPDATE. The key's
/// secret is read through `gw_v1_tsig_keys` (the AAD of the encrypted secret is the key id).
///
/// # Errors
/// Database errors or a granted key that cannot be read.
pub async fn update_config(
    db: &Db,
    kek: Option<&Kek>,
    zone_id: &str,
) -> anyhow::Result<UpdateConfig> {
    let sql = db.sql(db.pick(
        "SELECT key_name, to_json(coalesce(types, '{}'::text[])), name_suffix FROM gw_v1_zone_update_grants WHERE zone_id = $1",
        "SELECT key_name, types, name_suffix FROM gw_v1_zone_update_grants WHERE zone_id = $1",
        "SELECT key_name, types, name_suffix FROM gw_v1_zone_update_grants WHERE zone_id = $1",
    ));
    let rows: Result<Vec<(String, Vec<String>, String)>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(zone_id).fetch_all(pool).await {
            Ok(rows) => rows
                .iter()
                .map(|r| {
                    let types = db::json(r, 1)?
                        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                        .unwrap_or_default();
                    Ok((
                        db::text(r, 0)?.unwrap_or_default(),
                        types,
                        db::text(r, 2)?.unwrap_or_default(),
                    ))
                })
                .collect(),
            Err(e) => Err(e),
        }
    });
    let rows = match rows {
        Ok(rows) => rows,
        Err(e) if db::missing_relation(&e) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let mut grants = Vec::with_capacity(rows.len());
    for (key_name, types, name_suffix) in rows {
        grants.push(UpdateGrant {
            key: tsig(db, kek, &key_name).await?,
            types,
            name_suffix,
        });
    }
    Ok(UpdateConfig { grants })
}

/// `(zone_id, serial, keys + policy fingerprint)` of a signed snapshot.
type SignedKey = (String, u64, String);

/// Signed records by zone, serial and key set: every node gets byte-identical signatures (and the
/// gateway signs once) for one published serial. Bounded; an entry is re-signed after the policy's
/// validity minus its resign-before window.
#[derive(Debug, Default)]
pub struct SignedCache(Mutex<HashMap<SignedKey, SignedEntry>>);

/// When the set was signed, how long it may be reused, and the generated records.
type SignedEntry = (Instant, Duration, Arc<Vec<ProtoRecord>>);

const SIGNED_CACHE_ENTRIES: usize = 256;

impl SignedCache {
    fn get(&self, key: &SignedKey) -> Option<Arc<Vec<ProtoRecord>>> {
        let map = self.0.lock().ok()?;
        map.get(key)
            .filter(|(at, max, _)| at.elapsed() < *max)
            .map(|(_, _, records)| Arc::clone(records))
    }

    /// Stores `records` unless an entry for `key` is already there (first signer wins, so concurrent
    /// misses still hand out one signature set); returns the stored set.
    fn put(
        &self,
        key: SignedKey,
        max: Duration,
        records: Vec<ProtoRecord>,
    ) -> Arc<Vec<ProtoRecord>> {
        let records = Arc::new(records);
        let Ok(mut map) = self.0.lock() else {
            return records;
        };
        // Expired entries and older serials of the same zone go first.
        map.retain(|k, (at, max, _)| {
            at.elapsed() < *max && (k.0 != key.0 || (k.1 == key.1 && k.2 == key.2))
        });
        if !map.contains_key(&key) && map.len() >= SIGNED_CACHE_ENTRIES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (at, _, _))| *at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        Arc::clone(&map.entry(key).or_insert((Instant::now(), max, records)).2)
    }
}

/// `gw_v1_zone_dnssec_policy` row.
type PolicyRow = (String, String, i64, i64, i64, i64, i64);
/// `gw_v1_tls_certificates` row (expiry as epoch seconds).
type CertRow = (String, Option<String>, String, String, i64);

/// Zone policy from `gw_v1_zone_dnssec_policy`; no row (or no view yet) = defaults with the snapshot's denial.
async fn policy(db: &Db, zone_id: &str, snapshot_denial: &str) -> anyhow::Result<Policy> {
    let mut policy = Policy {
        denial: if snapshot_denial == "nsec" {
            Denial::Nsec
        } else {
            Denial::Nsec3
        },
        ..Policy::default()
    };
    let sql = db.sql(
        "SELECT key_model, denial, nsec3_iterations, signature_validity_days, resign_before_days, dnskey_ttl, publish_cds \
         FROM gw_v1_zone_dnssec_policy WHERE zone_id = $1",
    );
    let row: Result<Option<PolicyRow>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(zone_id).fetch_optional(pool).await {
            Ok(row) => row
                .map(|r| -> Result<PolicyRow, sqlx::Error> {
                    Ok((
                        db::text(&r, 0)?.unwrap_or_default(),
                        db::text(&r, 1)?.unwrap_or_default(),
                        db::int(&r, 2)?.unwrap_or(0),
                        db::int(&r, 3)?.unwrap_or(14),
                        db::int(&r, 4)?.unwrap_or(12),
                        db::int(&r, 5)?.unwrap_or(3_600),
                        db::int(&r, 6)?.unwrap_or(0),
                    ))
                })
                .transpose(),
            Err(e) => Err(e),
        }
    });
    let row = match row {
        Ok(row) => row,
        Err(e) if db::missing_relation(&e) => None,
        Err(e) => return Err(e.into()),
    };
    if let Some((model, denial, iterations, validity, resign, ttl, cds)) = row {
        let clamp = |v: i64, lo: i64, hi: i64| u32::try_from(v.clamp(lo, hi)).unwrap_or_default();
        policy.csk = model == "csk";
        policy.denial = match denial.as_str() {
            "nsec" => Denial::Nsec,
            "nsec3_optout" => Denial::Nsec3OptOut,
            _ => Denial::Nsec3,
        };
        policy.nsec3_iterations = u16::try_from(iterations.clamp(0, 500)).unwrap_or_default();
        policy.signature_validity_days = clamp(validity, 1, 365);
        policy.resign_before_days = clamp(resign, 0, i64::from(policy.signature_validity_days) - 1);
        policy.dnskey_ttl = clamp(ttl, 0, 604_800);
        policy.publish_cds = cds != 0;
    }
    Ok(policy)
}

struct KeyRow {
    key_id: String,
    role: String,
    algorithm: i64,
    public_key: String,
    private_key: Option<String>,
    state: String,
    storage: String,
}

/// Key rows of a zone; `storage` (database | pkcs11 | offline) defaults to `database` on older views.
async fn key_rows(db: &Db, zone_id: &str) -> anyhow::Result<Vec<KeyRow>> {
    let with_storage = db.sql(
        "SELECT key_id, role, algorithm, public_key, private_key, state, storage FROM gw_v1_dnssec_keys WHERE zone_id = $1",
    );
    let without = db.sql(
        "SELECT key_id, role, algorithm, public_key, private_key, state FROM gw_v1_dnssec_keys WHERE zone_id = $1",
    );
    for sql in [with_storage, without] {
        let rows: Result<Vec<KeyRow>, sqlx::Error> = on_db!(db, pool => {
            match sqlx::query(&sql).bind(zone_id).fetch_all(pool).await {
                Ok(rows) => rows
                    .iter()
                    .map(|r| {
                        Ok(KeyRow {
                            key_id: db::text(r, 0)?.unwrap_or_default(),
                            role: db::text(r, 1)?.unwrap_or_default(),
                            algorithm: db::int(r, 2)?.unwrap_or_default(),
                            public_key: db::text(r, 3)?.unwrap_or_default(),
                            private_key: db::text(r, 4)?,
                            state: db::text(r, 5)?.unwrap_or_default(),
                            storage: if sqlx::Row::len(r) > 6 {
                                db::text(r, 6)?.unwrap_or_default()
                            } else {
                                String::new()
                            },
                        })
                    })
                    .collect(),
                Err(e) => Err(e),
            }
        });
        match rows {
            Ok(rows) => return Ok(rows),
            Err(e) if db::missing_relation(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("gw_v1_dnssec_keys is not available")
}

/// RRSIGs made by an offline KSK (`gw_v1_dnssec_offline_signatures.rrsig`, base64 RDATA).
async fn imported_signatures(db: &Db, zone_id: &str) -> anyhow::Result<Vec<Vec<u8>>> {
    let sql = db.sql("SELECT rrsig FROM gw_v1_dnssec_offline_signatures WHERE zone_id = $1");
    let rows: Result<Vec<String>, sqlx::Error> = on_db!(db, pool => {
        match sqlx::query(&sql).bind(zone_id).fetch_all(pool).await {
            Ok(rows) => rows.iter().map(|r| Ok(db::text(r, 0)?.unwrap_or_default())).collect(),
            Err(e) => Err(e),
        }
    });
    match rows {
        Ok(rows) => Ok(rows
            .iter()
            .map(|b| STANDARD.decode(b.trim()))
            .collect::<Result<_, _>>()?),
        Err(e) if db::missing_relation(&e) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Adds TSIG material, UPDATE grants and, for DNSSEC zones, the signatures and denial chain to a snapshot.
///
/// # Errors
/// Keys or secrets that cannot be read; a signed zone is never served unsigned.
pub async fn finish_snapshot(
    db: &Db,
    kek: Option<&Kek>,
    hsm: Option<&Hsm>,
    cache: &SignedCache,
    snapshot: &mut ZoneSnapshot,
    json: &SnapshotJson,
) -> anyhow::Result<()> {
    if let Some(name) = json.tsig_name() {
        snapshot.tsig = tsig(db, kek, name).await?;
    }
    snapshot.update = Some(update_config(db, kek, &snapshot.zone_id).await?);
    let Some(settings) = json.dnssec.as_ref().filter(|d| d.enabled) else {
        return Ok(());
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot sign zones")
    })?;
    let rows = key_rows(db, &snapshot.zone_id).await?;
    let policy = policy(db, &snapshot.zone_id, &settings.denial).await?;
    // A key or policy change at the same serial must not reuse the old signatures.
    let mut fingerprint: Vec<String> = rows
        .iter()
        .map(|r| format!("{}:{}:{}:{}", r.key_id, r.role, r.state, r.storage))
        .collect();
    fingerprint.sort();
    let imported = if rows.iter().any(|r| r.storage == "offline") {
        imported_signatures(db, &snapshot.zone_id).await?
    } else {
        Vec::new()
    };
    let cache_key = (
        snapshot.zone_id.clone(),
        snapshot.serial,
        format!(
            "{policy:?}|{}|{}",
            fingerprint.join(","),
            imported
                .iter()
                .map(|s| STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, s)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    if let Some(signed) = cache.get(&cache_key) {
        snapshot.records.extend(signed.iter().cloned());
        return Ok(());
    }
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let private = match row.storage.as_str() {
            "pkcs11" => Private::Pkcs11(row.private_key.unwrap_or_default()),
            "offline" => Private::Offline,
            _ => Private::Der(kek.decrypt(
                row.private_key.as_deref().unwrap_or_default(),
                &format!("dnssec:{}", row.key_id),
            )?),
        };
        keys.push(KeyMaterial {
            ksk: row.role != "zsk",
            algorithm: u8::try_from(row.algorithm)?,
            public_key: STANDARD.decode(row.public_key.trim())?,
            private,
            active: row.state == "active",
        });
    }
    let now = u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let signed = dnssec::sign_zone(
        &snapshot.name,
        u32::try_from(snapshot.serial)?,
        &json.soa,
        &json.records,
        &ZoneKeys {
            keys: &keys,
            imported: &imported,
            hsm: hsm.map(|h| h as &dyn dnssec::KeyStore),
        },
        &policy,
        now,
    )?;
    let signed = cache.put(cache_key, Duration::from_secs(policy.reuse_secs()), signed);
    snapshot.records.extend(signed.iter().cloned());
    Ok(())
}

/// Certificate for a node's cluster, or the global one (`cluster_id` NULL), newest first. A currently
/// valid certificate always wins over an expired one, whatever its scope. `cert_id` (docs/16 C36: the
/// per-transport choice of the Control Plane) narrows it to that certificate, still within the node's
/// scopes.
///
/// # Errors
/// Database errors, a missing KEK or a key that does not decrypt.
pub async fn tls_certificate(
    db: &Db,
    kek: Option<&Kek>,
    cluster: Option<&str>,
    cert_id: Option<&str>,
) -> anyhow::Result<Option<(String, String, i64)>> {
    let epoch = db.pick(
        "extract(epoch FROM not_after)::bigint",
        "CAST(UNIX_TIMESTAMP(not_after) AS SIGNED)",
        "CAST(strftime('%s', not_after) AS INTEGER)",
    );
    let sql = format!(
        "SELECT cert_id, cluster_id, cert_pem, private_key, {epoch} FROM gw_v1_tls_certificates"
    );
    let rows: Vec<CertRow> = on_db!(db, pool => {
        sqlx::query(&sql)
            .fetch_all(pool)
            .await?
            .iter()
            .map(|r| {
                Ok((
                    db::text(r, 0)?.unwrap_or_default(),
                    db::text(r, 1)?,
                    db::text(r, 2)?.unwrap_or_default(),
                    db::text(r, 3)?.unwrap_or_default(),
                    db::int(r, 4)?.unwrap_or_default(),
                ))
            })
            .collect::<Result<_, sqlx::Error>>()?
    });
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let Some((cert_id, _, cert_pem, private_key, not_after)) = rows
        .into_iter()
        .filter(|r| r.1.is_none() || r.1.as_deref() == cluster)
        .filter(|r| cert_id.is_none_or(|id| r.0.eq_ignore_ascii_case(id)))
        .max_by_key(|r| (r.4 > now, r.1.is_some(), r.4))
    else {
        return Ok(None);
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot read TLS keys")
    })?;
    let key = kek.decrypt(&private_key, &format!("tls:{cert_id}"))?;
    Ok(Some((cert_pem, String::from_utf8(key)?, not_after)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(tag: &str) -> Vec<ProtoRecord> {
        vec![ProtoRecord {
            name: tag.into(),
            ..ProtoRecord::default()
        }]
    }

    #[test]
    fn signed_cache_hands_out_one_set_per_serial() {
        let cache = SignedCache::default();
        let key = |serial: u64| ("Z".to_string(), serial, "keys".to_string());
        let day = Duration::from_secs(86_400);
        // Two concurrent misses: the second signer gets the first one's records.
        assert_eq!(cache.put(key(1), day, records("first"))[0].name, "first");
        assert_eq!(cache.put(key(1), day, records("second"))[0].name, "first");
        assert_eq!(cache.get(&key(1)).expect("hit")[0].name, "first");
        // A new serial replaces the zone's old entry; other zones are bounded by count.
        cache.put(key(2), day, records("next"));
        assert!(cache.get(&key(1)).is_none());
        for i in 0..SIGNED_CACHE_ENTRIES + 10 {
            cache.put((format!("Z{i}"), 1, String::new()), day, records("x"));
        }
        assert!(cache.0.lock().expect("lock").len() <= SIGNED_CACHE_ENTRIES);
        // Past the policy's reuse window the set is signed again.
        cache.put(key(3), Duration::ZERO, records("old"));
        assert!(cache.get(&key(3)).is_none());
    }
}
