//! Onda 8 data the gateway adds to what it serves (docs/12): DNSSEC signatures, TSIG secrets and
//! TLS certificates, all read from contract views and decrypted with the shared KEK.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use magic_dns_proto::v1::{Record as ProtoRecord, TsigKey, ZoneSnapshot};
use tokio_postgres::Client;

use crate::dnssec::{self, Denial, KeyMaterial};
use crate::secrets::Kek;
use crate::snapshot::SnapshotJson;

/// TSIG key by name (`gw_v1_tsig_keys`), secret decrypted.
///
/// # Errors
/// Database errors, a missing KEK or a secret that does not decrypt.
pub async fn tsig(
    client: &Client,
    kek: Option<&Kek>,
    name: &str,
) -> anyhow::Result<Option<TsigKey>> {
    let Some(row) = client
        .query_opt(
            "SELECT key_id::text, name, algorithm, secret FROM gw_v1_tsig_keys WHERE lower(name) = lower($1)",
            &[&name],
        )
        .await?
    else {
        // Fail closed: serving the zone without its key would open transfers to IP checks alone.
        anyhow::bail!("zone references an unknown TSIG key {name}");
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot read TSIG keys")
    })?;
    let key_id: String = row.get(0);
    let secret = kek.decrypt(&row.get::<_, String>(3), &format!("tsig:{key_id}"))?;
    Ok(Some(TsigKey {
        name: row.get(1),
        algorithm: row.get(2),
        secret,
    }))
}

/// `(zone_id, serial, key fingerprint)` of a signed snapshot.
type SignedKey = (String, u64, String);

/// Signed records by zone, serial and key set: every node gets byte-identical signatures (and the
/// gateway signs once) for one published serial. Bounded; entries are re-signed after [`SIGNED_MAX_AGE`].
#[derive(Debug, Default)]
pub struct SignedCache(Mutex<HashMap<SignedKey, SignedEntry>>);

/// When the set was signed, and the generated records (DNSKEY, RRSIG, NSEC/NSEC3...).
type SignedEntry = (Instant, Arc<Vec<ProtoRecord>>);

const SIGNED_CACHE_ENTRIES: usize = 256;
/// Signatures last 14 days: a cached set handed out keeps at least 12 days of validity.
const SIGNED_MAX_AGE: Duration = Duration::from_secs(2 * 86_400);

impl SignedCache {
    fn get(&self, key: &SignedKey) -> Option<Arc<Vec<ProtoRecord>>> {
        let map = self.0.lock().ok()?;
        map.get(key)
            .filter(|(at, _)| at.elapsed() < SIGNED_MAX_AGE)
            .map(|(_, records)| Arc::clone(records))
    }

    /// Stores `records` unless an entry for `key` is already there (first signer wins, so concurrent
    /// misses still hand out one signature set); returns the stored set.
    fn put(&self, key: SignedKey, records: Vec<ProtoRecord>) -> Arc<Vec<ProtoRecord>> {
        let records = Arc::new(records);
        let Ok(mut map) = self.0.lock() else {
            return records;
        };
        // Expired entries and older serials of the same zone go first.
        map.retain(|k, (at, _)| {
            at.elapsed() < SIGNED_MAX_AGE && (k.0 != key.0 || (k.1 == key.1 && k.2 == key.2))
        });
        if !map.contains_key(&key) && map.len() >= SIGNED_CACHE_ENTRIES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        Arc::clone(&map.entry(key).or_insert((Instant::now(), records)).1)
    }
}

/// Adds TSIG material and, for DNSSEC zones, the signatures and denial chain to a snapshot.
///
/// # Errors
/// Keys or secrets that cannot be read; a signed zone is never served unsigned.
pub async fn finish_snapshot(
    client: &Client,
    kek: Option<&Kek>,
    cache: &SignedCache,
    snapshot: &mut ZoneSnapshot,
    json: &SnapshotJson,
) -> anyhow::Result<()> {
    if let Some(name) = json.tsig_name() {
        snapshot.tsig = tsig(client, kek, name).await?;
    }
    let Some(settings) = json.dnssec.as_ref().filter(|d| d.enabled) else {
        return Ok(());
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot sign zones")
    })?;
    let rows = client
        .query(
            "SELECT key_id::text, role, algorithm::int, public_key, private_key, state \
             FROM gw_v1_dnssec_keys WHERE zone_id::text = $1",
            &[&snapshot.zone_id],
        )
        .await?;
    // A key change (activation, retirement) at the same serial must not reuse the old signatures.
    let mut fingerprint: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}:{}:{}",
                r.get::<_, String>(0),
                r.get::<_, String>(1),
                r.get::<_, String>(5)
            )
        })
        .collect();
    fingerprint.sort();
    let cache_key = (
        snapshot.zone_id.clone(),
        snapshot.serial,
        format!("{}|{}", settings.denial, fingerprint.join(",")),
    );
    if let Some(signed) = cache.get(&cache_key) {
        snapshot.records.extend(signed.iter().cloned());
        return Ok(());
    }
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let key_id: String = row.get(0);
        let state: String = row.get(5);
        keys.push(KeyMaterial {
            ksk: row.get::<_, String>(1) == "ksk",
            algorithm: u8::try_from(row.get::<_, i32>(2))?,
            public_key: STANDARD.decode(row.get::<_, String>(3))?,
            private_key: kek.decrypt(&row.get::<_, String>(4), &format!("dnssec:{key_id}"))?,
            active: state == "active",
        });
    }
    let denial = if settings.denial == "nsec" {
        Denial::Nsec
    } else {
        Denial::Nsec3
    };
    let now = u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let signed = dnssec::sign_zone(
        &snapshot.name,
        u32::try_from(snapshot.serial)?,
        &json.soa,
        &json.records,
        &keys,
        denial,
        now,
    )?;
    let signed = cache.put(cache_key, signed);
    snapshot.records.extend(signed.iter().cloned());
    Ok(())
}

/// Certificate for a node's cluster, or the global one (`cluster_id` NULL), newest first. A currently
/// valid certificate always wins over an expired one, whatever its scope.
///
/// # Errors
/// Database errors, a missing KEK or a key that does not decrypt.
pub async fn tls_certificate(
    client: &Client,
    kek: Option<&Kek>,
    node_id: &str,
) -> anyhow::Result<Option<(String, String, i64)>> {
    let Some(row) = client
        .query_opt(
            "SELECT c.cert_id::text, c.cert_pem, c.private_key, extract(epoch FROM c.not_after)::bigint \
             FROM gw_v1_tls_certificates c \
             LEFT JOIN gw_v1_nodes n ON n.node_id::text = $1 \
             WHERE c.cluster_id IS NULL OR c.cluster_id = n.cluster_id \
             ORDER BY coalesce(c.not_after > now(), false) DESC, (c.cluster_id IS NULL), c.not_after DESC LIMIT 1",
            &[&node_id],
        )
        .await?
    else {
        return Ok(None);
    };
    let kek = kek.ok_or_else(|| {
        anyhow::anyhow!("MAGICDNS_GATEWAY_SECRETS_KEY not set: cannot read TLS keys")
    })?;
    let cert_id: String = row.get(0);
    let key = kek.decrypt(&row.get::<_, String>(2), &format!("tls:{cert_id}"))?;
    Ok(Some((row.get(1), String::from_utf8(key)?, row.get(3))))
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
        // Two concurrent misses: the second signer gets the first one's records.
        assert_eq!(cache.put(key(1), records("first"))[0].name, "first");
        assert_eq!(cache.put(key(1), records("second"))[0].name, "first");
        assert_eq!(cache.get(&key(1)).expect("hit")[0].name, "first");
        // A new serial replaces the zone's old entry; other zones are bounded by count.
        cache.put(key(2), records("next"));
        assert!(cache.get(&key(1)).is_none());
        for i in 0..SIGNED_CACHE_ENTRIES + 10 {
            cache.put((format!("Z{i}"), 1, String::new()), records("x"));
        }
        assert!(cache.0.lock().expect("lock").len() <= SIGNED_CACHE_ENTRIES);
    }
}
