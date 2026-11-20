//! Onda 8 data the gateway adds to what it serves (docs/12): DNSSEC signatures, TSIG secrets and
//! TLS certificates, all read from contract views and decrypted with the shared KEK.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use magic_dns_proto::v1::{TsigKey, ZoneSnapshot};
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

/// Adds TSIG material and, for DNSSEC zones, the signatures and denial chain to a snapshot.
///
/// # Errors
/// Keys or secrets that cannot be read; a signed zone is never served unsigned.
pub async fn finish_snapshot(
    client: &Client,
    kek: Option<&Kek>,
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
    snapshot.records.extend(signed);
    Ok(())
}

/// Certificate for a node's cluster, or the global one (`cluster_id` NULL), newest first.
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
             ORDER BY (c.cluster_id IS NULL), c.not_after DESC LIMIT 1",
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
