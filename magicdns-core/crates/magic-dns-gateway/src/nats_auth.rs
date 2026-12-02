//! NATS auth callout (NATS ≥ 2.10, docs/16 B2, decisão 8-1). Nodes connect with their mTLS certificate only;
//! the server asks the gateway on `$SYS.REQ.USER.AUTH`, the gateway checks the certificate CN (`node_id`)
//! against `gw_v1_nodes` and answers with a user JWT valid for 300 s whose permissions only let the node
//! subscribe to its own subjects (publish denied). Isolated nodes are refused and, with a system-account
//! user configured, their live connection is kicked within [`WATCH`].
//!
//! JWTs are nkey-signed (Ed25519) by the callout issuer account key (`MAGICDNS_GATEWAY_NATS_ISSUER_SEED`,
//! `SA…`; generate one with `magic-dns-gateway nats-issuer`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

use crate::db::{self, Db, on_db};

/// User JWT lifetime: the server closes the connection when it expires and the node authenticates again.
pub const USER_JWT_SECS: u64 = 300;
/// How often connected nodes are checked against `gw_v1_nodes` (kick of isolated nodes).
pub const WATCH: Duration = Duration::from_secs(5);

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PREFIX_SEED: u8 = 18 << 3;
const PREFIX_ACCOUNT: u8 = 0;

fn crc16(data: &[u8]) -> u16 {
    // CRC-16/XMODEM, as in nkeys.
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn base32(bytes: &[u8]) -> String {
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut buffer, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in text.bytes() {
        let v = u32::try_from(BASE32.iter().position(|&x| x == c)?).ok()?;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
    }
    Some(out)
}

/// Encoded nkey public key (`A…` for accounts).
fn encode_public(prefix: u8, key: &[u8]) -> String {
    let mut raw = Vec::with_capacity(35);
    raw.push(prefix);
    raw.extend_from_slice(key);
    raw.extend_from_slice(&crc16(&raw).to_le_bytes());
    base32(&raw)
}

/// Encoded account seed (`SA…`).
fn encode_account_seed(seed: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(36);
    raw.push(PREFIX_SEED | (PREFIX_ACCOUNT >> 5));
    raw.push((PREFIX_ACCOUNT & 31) << 3);
    raw.extend_from_slice(seed);
    raw.extend_from_slice(&crc16(&raw).to_le_bytes());
    base32(&raw)
}

/// The callout issuer: an account nkey.
pub struct Issuer {
    pair: Ed25519KeyPair,
    public: String,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// From an account seed (`SA…`).
    ///
    /// # Errors
    /// Not an account seed, or a bad checksum.
    pub fn from_seed(seed: &str) -> anyhow::Result<Self> {
        let raw = unbase32(seed.trim()).ok_or_else(|| anyhow::anyhow!("seed is not base32"))?;
        anyhow::ensure!(raw.len() == 36, "seed has the wrong length");
        let (body, crc) = raw.split_at(34);
        anyhow::ensure!(
            crc16(body).to_le_bytes() == [crc[0], crc[1]],
            "seed checksum mismatch"
        );
        anyhow::ensure!(
            body[0] & 0xF8 == PREFIX_SEED
                && ((body[0] & 7) << 5 | (body[1] & 0xF8) >> 3) == PREFIX_ACCOUNT,
            "not an account seed (SA…)"
        );
        let pair = Ed25519KeyPair::from_seed_unchecked(&body[2..])
            .map_err(|e| anyhow::anyhow!("seed: {e}"))?;
        let public = encode_public(PREFIX_ACCOUNT, pair.public_key().as_ref());
        Ok(Self { pair, public })
    }

    /// A new random account key pair: `(seed, public key)`.
    ///
    /// # Errors
    /// No system randomness.
    pub fn generate() -> anyhow::Result<(String, String)> {
        let mut seed = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
            .map_err(|_| anyhow::anyhow!("no randomness"))?;
        let encoded = encode_account_seed(&seed);
        let public = Self::from_seed(&encoded)?.public;
        Ok((encoded, public))
    }

    /// Encodes and signs `claims` (jti = base32 SHA-256 of the claims without it, as nats-io/jwt).
    fn jwt(&self, mut claims: Value) -> String {
        if let Some(obj) = claims.as_object_mut() {
            obj.insert("iss".into(), self.public.clone().into());
            obj.remove("jti");
            let digest = ring::digest::digest(&ring::digest::SHA256, claims.to_string().as_bytes());
            if let Some(obj) = claims.as_object_mut() {
                obj.insert("jti".into(), base32(digest.as_ref()).into());
            }
        }
        let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
        let body = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{body}");
        let signature = URL_SAFE_NO_PAD.encode(self.pair.sign(signing_input.as_bytes()));
        format!("{signing_input}.{signature}")
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Subjects a node may subscribe to (docs/16 §2.7).
#[must_use]
pub fn node_subscriptions(node: &str, cluster: Option<&str>) -> Vec<String> {
    let mut allow = vec![
        "magicdns.zone.delta".to_owned(),
        "magicdns.filter.updated".to_owned(),
        "magicdns.views.updated".to_owned(),
        "magicdns.config.updated".to_owned(),
        format!("magicdns.node.{node}.>"),
    ];
    if let Some(cluster) = cluster.filter(|c| !c.is_empty()) {
        allow.push(format!("magicdns.cluster.{cluster}.>"));
    }
    allow
}

/// Decoded claims of the server's `authorization_request` JWT (signature not checked: only the server can
/// publish on `$SYS.REQ.USER.AUTH` in the callout account).
fn request_claims(token: &[u8]) -> anyhow::Result<Value> {
    let text = std::str::from_utf8(token)?;
    let body = text
        .split('.')
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("authorization request is not a JWT"))?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?)
}

/// `node_id` (certificate CN) of the client in an authorization request.
fn client_node(claims: &Value) -> Option<String> {
    let tls = &claims["nats"]["client_tls"];
    let pem = tls["verified_chains"][0][0]
        .as_str()
        .or_else(|| tls["certs"][0].as_str())?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    crate::tls::common_name(&pem.contents)
}

/// Where a node's current connection lives: `(server id, client id)`.
type Connections = Arc<Mutex<HashMap<String, (String, u64)>>>;

/// Serves the callout and watches for isolated nodes.
#[derive(Debug, Clone)]
pub struct Callout {
    pub db: Db,
    pub issuer: Arc<Issuer>,
    /// Account the node users are placed in (`aud` of the user JWT).
    pub account: String,
    pub connections: Connections,
}

impl Callout {
    /// Decision for one request: the signed `authorization_response`.
    async fn answer(&self, request: &[u8]) -> anyhow::Result<String> {
        let claims = request_claims(request)?;
        let user_nkey = claims["nats"]["user_nkey"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let server = claims["nats"]["server_id"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let cid = claims["nats"]["client_info"]["id"]
            .as_u64()
            .unwrap_or_default();
        let iat = now();
        let mut response = json!({
            "iat": iat,
            "sub": user_nkey,
            "aud": server,
            "nats": {"type": "authorization_response", "version": 2},
        });
        let decision = match client_node(&claims) {
            None => Err("client certificate without a node id".to_owned()),
            Some(node) => match crate::services::node_status(&self.db, &node).await {
                Ok(Some((status, cluster))) if status != "isolated" => Ok((node, cluster)),
                Ok(Some(_)) => Err(format!("node {node} is isolated")),
                Ok(None) => Err(format!("unknown node {node}")),
                Err(e) => Err(format!("database unavailable: {e}")),
            },
        };
        match decision {
            Ok((node, cluster)) => {
                let user = json!({
                    "iat": iat,
                    "exp": iat + USER_JWT_SECS,
                    "name": node,
                    "sub": user_nkey,
                    "aud": self.account,
                    "nats": {
                        "pub": {"deny": [">"]},
                        "sub": {"allow": node_subscriptions(&node, cluster.as_deref())},
                        "subs": -1, "data": -1, "payload": -1,
                        "type": "user", "version": 2,
                    },
                });
                response["nats"]["jwt"] = self.issuer.jwt(user).into();
                if let Ok(mut map) = self.connections.lock() {
                    map.insert(node.clone(), (server, cid));
                }
                tracing::debug!(%node, "NATS connection authorized");
            }
            Err(reason) => {
                tracing::warn!(%reason, "NATS connection refused");
                response["nats"]["error"] = reason.into();
            }
        }
        Ok(self.issuer.jwt(response))
    }

    /// Answers `$SYS.REQ.USER.AUTH` forever.
    pub async fn serve(self, nats: async_nats::Client) {
        loop {
            match nats.subscribe("$SYS.REQ.USER.AUTH").await {
                Ok(mut requests) => {
                    tracing::info!(issuer = %self.issuer.public, "serving the NATS auth callout");
                    while let Some(msg) = requests.next().await {
                        let Some(reply) = msg.reply.clone() else {
                            continue;
                        };
                        match self.answer(&msg.payload).await {
                            Ok(jwt) => {
                                if let Err(e) = nats.publish(reply, jwt.into()).await {
                                    tracing::warn!(error = %e, "auth callout reply failed");
                                }
                            }
                            Err(e) => tracing::warn!(error = %e, "malformed auth callout request"),
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "auth callout subscription failed"),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Kicks the live connection of nodes that became isolated or were removed (needs a system-account
    /// client; without it the JWT expiry closes the connection within [`USER_JWT_SECS`]).
    pub async fn watch(self, sys: async_nats::Client) {
        loop {
            tokio::time::sleep(WATCH).await;
            let tracked: Vec<String> = match self.connections.lock() {
                Ok(map) => map.keys().cloned().collect(),
                Err(_) => continue,
            };
            if tracked.is_empty() {
                continue;
            }
            let allowed: Result<HashMap<String, String>, sqlx::Error> = on_db!(&self.db, pool => {
                match sqlx::query("SELECT node_id, status FROM gw_v1_nodes").fetch_all(pool).await {
                    Ok(rows) => rows
                        .iter()
                        .map(|r| Ok((db::text(r, 0)?.unwrap_or_default(), db::text(r, 1)?.unwrap_or_default())))
                        .collect(),
                    Err(e) => Err(e),
                }
            });
            let Ok(status) = allowed else { continue };
            for node in tracked {
                if status.get(&node).is_some_and(|s| s != "isolated") {
                    continue;
                }
                let Some((server, cid)) = self
                    .connections
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&node))
                else {
                    continue;
                };
                let subject = format!("$SYS.REQ.SERVER.{server}.KICK");
                match sys
                    .request(subject, json!({"cid": cid}).to_string().into())
                    .await
                {
                    Ok(_) => {
                        tracing::info!(%node, cid, "NATS connection of an isolated node closed");
                    }
                    Err(e) => tracing::warn!(%node, error = %e, "could not kick an isolated node"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nkeys_and_jwts_follow_the_nats_formats() {
        assert_eq!(crc16(b"123456789"), 0x31C3);
        let (seed, public) = Issuer::generate().expect("pair");
        assert!(seed.starts_with("SA") && public.starts_with('A'));
        assert_eq!(public.len(), 56);
        let issuer = Issuer::from_seed(&seed).expect("seed");
        assert_eq!(issuer.public, public);
        assert!(Issuer::from_seed(&seed.replace('A', "B")).is_err());

        let jwt = issuer.jwt(json!({"sub": "UABC", "nats": {"type": "user"}}));
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("b64")).expect("json");
        assert_eq!(claims["iss"], public);
        assert!(claims["jti"].as_str().is_some_and(|j| j.len() == 52));
        let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig");
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            issuer.pair.public_key().as_ref(),
        )
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("signature verifies");
    }

    #[test]
    fn node_permissions_cover_only_its_subjects() {
        let allow = node_subscriptions("01NODE", Some("01CLUSTER"));
        assert!(allow.contains(&"magicdns.node.01NODE.>".to_owned()));
        assert!(allow.contains(&"magicdns.cluster.01CLUSTER.>".to_owned()));
        assert!(
            !allow
                .iter()
                .any(|s| s == "magicdns.>" || s.contains("OTHER"))
        );
        assert_eq!(node_subscriptions("01NODE", None).len(), 5);
    }

    #[tokio::test]
    async fn isolated_and_unknown_nodes_are_refused() {
        let db = Db::connect("sqlite::memory:", 1).expect("db");
        let Db::Lite(pool) = &db else { unreachable!() };
        sqlx::raw_sql(
            "CREATE TABLE gw_v1_nodes (node_id text, cluster_id text, name text, status text);
             INSERT INTO gw_v1_nodes VALUES ('01OK', 'C1', 'a', 'online'), ('01ISO', 'C1', 'b', 'isolated');",
        )
        .execute(pool)
        .await
        .expect("schema");
        let (seed, _) = Issuer::generate().expect("pair");
        let callout = Callout {
            db,
            issuer: Arc::new(Issuer::from_seed(&seed).expect("issuer")),
            account: "MAGICDNS".into(),
            connections: Connections::default(),
        };
        let request = |cn: &str| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            let key = rcgen::KeyPair::generate().expect("key");
            let pem = params.self_signed(&key).expect("cert").pem();
            let claims = json!({"nats": {
                "user_nkey": "UXYZ", "server_id": {"id": "NSERVER"}, "client_info": {"id": 7},
                "client_tls": {"verified_chains": [[pem]]}, "type": "authorization_request", "version": 2,
            }});
            format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))
        };
        let decode = |jwt: &str| -> Value {
            serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(jwt.split('.').nth(1).expect("body"))
                    .expect("b64"),
            )
            .expect("json")
        };
        let ok = decode(
            &callout
                .answer(request("01OK").as_bytes())
                .await
                .expect("answer"),
        );
        assert_eq!(
            (ok["sub"].as_str(), ok["aud"].as_str()),
            (Some("UXYZ"), Some("NSERVER"))
        );
        let user = decode(ok["nats"]["jwt"].as_str().expect("user jwt"));
        assert_eq!(user["aud"], "MAGICDNS");
        assert_eq!(
            user["exp"].as_u64(),
            user["iat"].as_u64().map(|i| i + USER_JWT_SECS)
        );
        assert_eq!(user["nats"]["pub"]["deny"][0], ">");
        assert!(
            callout
                .connections
                .lock()
                .expect("lock")
                .contains_key("01OK")
        );
        for refused in ["01ISO", "01NOPE"] {
            let r = decode(
                &callout
                    .answer(request(refused).as_bytes())
                    .await
                    .expect("answer"),
            );
            assert!(r["nats"]["error"].as_str().is_some(), "{refused}");
            assert!(r["nats"]["jwt"].is_null());
        }
    }
}
