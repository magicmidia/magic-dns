//! E2E sync (docs/16 B13) against the stack of `deploy/dev/e2e/compose.yaml`: Control Plane → gateway →
//! NATS (auth callout) → two magic-dnsd nodes in two clusters. Skipped unless `MAGICDNS_E2E=1`.
//!
//! ```text
//! docker compose -f deploy/dev/e2e/compose.yaml up -d --build --wait
//! MAGICDNS_E2E=1 cargo test -p magic-dnsd --test e2e_sync
//! ```
//!
//! Endpoints (defaults = the compose's published ports): `MAGICDNS_E2E_CP` (`http://127.0.0.1:18000`),
//! `MAGICDNS_E2E_NATS_MONITOR` (`http://127.0.0.1:18222`), `MAGICDNS_E2E_NODE_A`/`_NODE_B`
//! (`127.0.0.1:15301`/`15302`) and `MAGICDNS_E2E_SEED` (`deploy/dev/e2e/out/seed.json`, written by
//! `php artisan magicdns:e2e:seed`).

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail, ensure};
use base64::Engine as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use hickory_proto::rr::{Name, RData, Record, RecordType, TSigner};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

/// The gateway publishes within ~1 s; NATS + apply stays well under this.
const PROPAGATION: Duration = Duration::from_secs(10);

struct Stack {
    http: reqwest::Client,
    cp: String,
    nats_monitor: String,
    node_a: SocketAddr,
    node_b: SocketAddr,
    seed: Value,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

impl Stack {
    fn token(&self) -> &str {
        self.seed["api_token"].as_str().unwrap_or_default()
    }

    async fn api(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> anyhow::Result<Value> {
        let mut request = self
            .http
            .request(method, format!("{}/api/v1/{path}", self.cp))
            .bearer_auth(self.token())
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        ensure!(status.is_success(), "{path}: HTTP {status}: {text}");
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Nodes by name: (id, status).
    async fn node(&self, name: &str) -> anyhow::Result<(String, String)> {
        let nodes = self.api(reqwest::Method::GET, "nodes", None).await?;
        let node = nodes["data"]
            .as_array()
            .and_then(|all| all.iter().find(|n| n["name"] == name))
            .with_context(|| format!("node {name} not registered"))?;
        Ok((
            node["id"].as_str().unwrap_or_default().to_owned(),
            node["status"].as_str().unwrap_or_default().to_owned(),
        ))
    }

    /// Names of the magic-dnsd connections the NATS server holds (`/connz`).
    async fn nats_clients(&self) -> anyhow::Result<Vec<String>> {
        let connz: Value = self
            .http
            .get(format!("{}/connz?limit=1024", self.nats_monitor))
            .send()
            .await?
            .json()
            .await?;
        Ok(connz["connections"]
            .as_array()
            .map(|all| {
                all.iter()
                    .filter_map(|c| c["name"].as_str())
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default())
    }
}

/// The A addresses a node answers for `name` (empty: NXDOMAIN, REFUSED or no data).
async fn lookup_a(server: SocketAddr, name: &str) -> anyhow::Result<Vec<String>> {
    let mut m = Message::new(0x4e2e, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(&m.to_vec()?, server).await?;
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    Ok(Message::from_vec(&buf[..n])?
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.to_string()),
            _ => None,
        })
        .collect())
}

/// Polls `name` until the answer equals `expected` (within [`PROPAGATION`]).
async fn wait_answer(server: SocketAddr, name: &str, expected: &[&str]) -> anyhow::Result<()> {
    let deadline = Instant::now() + PROPAGATION;
    loop {
        let got = lookup_a(server, name).await.unwrap_or_default();
        if got == expected {
            return Ok(());
        }
        if Instant::now() > deadline {
            bail!("{server} answers {got:?} for {name}, expected {expected:?}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// RFC 2136 UPDATE of `zone`, adding `owner A address`, signed with the seed's TSIG key.
fn signed_update(
    zone: &str,
    owner: &str,
    address: [u8; 4],
    seed: &Value,
) -> anyhow::Result<Vec<u8>> {
    let mut m = Message::new(0x2136, MessageType::Query, OpCode::Update);
    m.add_query(Query::query(Name::from_ascii(zone)?, RecordType::SOA));
    m.authorities.push(Record::from_rdata(
        Name::from_ascii(owner)?,
        60,
        RData::A(A::new(address[0], address[1], address[2], address[3])),
    ));
    let secret = base64::engine::general_purpose::STANDARD
        .decode(seed["tsig"]["secret"].as_str().unwrap_or_default())?;
    let signer = TSigner::new(
        secret,
        TsigAlgorithm::HmacSha256,
        Name::from_ascii(seed["tsig"]["name"].as_str().unwrap_or_default())?,
        300,
    )?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (tsig, _) = signer.sign_message(&m, now)?;
    let mut bytes = m.to_vec()?;
    // BinEncoder writes from offset 0 of its buffer: encode the TSIG apart and append it.
    let mut record = Vec::new();
    tsig.emit(&mut BinEncoder::new(&mut record))?;
    bytes.extend_from_slice(&record);
    let additional = u16::from_be_bytes([bytes[10], bytes[11]]) + 1;
    bytes[10..12].copy_from_slice(&additional.to_be_bytes());
    Ok(bytes)
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario, steps in order
async fn control_plane_changes_reach_the_right_nodes() -> anyhow::Result<()> {
    if std::env::var("MAGICDNS_E2E").as_deref() != Ok("1") {
        eprintln!("skipped: needs deploy/dev/e2e running and MAGICDNS_E2E=1");
        return Ok(());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let seed_path = env_or(
        "MAGICDNS_E2E_SEED",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../deploy/dev/e2e/out/seed.json"
        ),
    );
    let stack = Stack {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?,
        cp: env_or("MAGICDNS_E2E_CP", "http://127.0.0.1:18000"),
        nats_monitor: env_or("MAGICDNS_E2E_NATS_MONITOR", "http://127.0.0.1:18222"),
        node_a: env_or("MAGICDNS_E2E_NODE_A", "127.0.0.1:15301").parse()?,
        node_b: env_or("MAGICDNS_E2E_NODE_B", "127.0.0.1:15302").parse()?,
        seed: serde_json::from_str(
            &std::fs::read_to_string(&seed_path).with_context(|| format!("seed {seed_path}"))?,
        )?,
    };
    let open = stack.seed["zones"]["open"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let bound = stack.seed["zones"]["bound"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    // Both nodes registered and heartbeating, each on NATS under its own identity.
    let deadline = Instant::now() + Duration::from_secs(120);
    let (b_id, a_id) = loop {
        let a = stack.node("node-a").await;
        let b = stack.node("node-b").await;
        let clients = stack.nats_clients().await.unwrap_or_default();
        if let (Ok((a_id, a_status)), Ok((b_id, b_status))) = (a, b) {
            let on_nats =
                |id: &str| clients.contains(&format!("magic-dnsd/{}", id.to_ascii_lowercase()));
            if a_status == "online" && b_status == "online" && on_nats(&a_id) && on_nats(&b_id) {
                break (b_id, a_id);
            }
        }
        ensure!(
            Instant::now() < deadline,
            "nodes not online on NATS after 120 s"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    eprintln!("nodes online: node-a={a_id} node-b={b_id}");

    // Unrestricted zone: every node serves it.
    // Fresh names per run: the stack can be reused (records from earlier runs stay).
    let run = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() % 1_000_000;
    let www = format!("www-{run}.{open}");
    stack
        .api(
            reqwest::Method::POST,
            &format!("zones/{open}/records"),
            Some(json!({"type": "A", "name": format!("www-{run}"), "content": "192.0.2.10", "ttl": 60})),
        )
        .await?;
    wait_answer(stack.node_a, &www, &["192.0.2.10"]).await?;
    wait_answer(stack.node_b, &www, &["192.0.2.10"]).await?;

    // Zone bound to cluster e2e-a: only node-a serves it, node-b never gets it.
    let app = format!("app-{run}.{bound}");
    stack
        .api(
            reqwest::Method::POST,
            &format!("zones/{bound}/records"),
            Some(json!({"type": "A", "name": format!("app-{run}"), "content": "192.0.2.20", "ttl": 60})),
        )
        .await?;
    wait_answer(stack.node_a, &app, &["192.0.2.20"]).await?;
    ensure!(
        lookup_a(stack.node_b, &app).await?.is_empty(),
        "node-b (cluster e2e-b) answers the zone bound to e2e-a"
    );

    // RFC 2136 through node-a: the Control Plane applies it and the delta reaches both nodes.
    let dynamic = format!("dyn-{run}.{open}");
    let update = signed_update(&open, &dynamic, [192, 0, 2, 30], &stack.seed)?;
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(&update, stack.node_a).await?;
    let mut buf = [0u8; 4096];
    let (n, _) =
        tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut buf)).await??;
    let code = Message::from_vec(&buf[..n])?.metadata.response_code;
    ensure!(code == ResponseCode::NoError, "UPDATE answered {code:?}");
    let records = stack
        .api(
            reqwest::Method::GET,
            &format!("zones/{open}/records?filter[type]=A"),
            None,
        )
        .await?;
    ensure!(
        records["data"]
            .as_array()
            .is_some_and(|all| all.iter().any(|r| r["content"] == "192.0.2.30"
                && r["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with(&format!("dyn-{run}"))))),
        "UPDATE not in the Control Plane: {records}"
    );
    wait_answer(stack.node_b, &dynamic, &["192.0.2.30"]).await?;

    // Isolating node-b closes its NATS connection (gateway kick) and the callout refuses it from then on.
    stack
        .api(
            reqwest::Method::POST,
            &format!("nodes/{b_id}/isolate"),
            Some(json!({"reason": "e2e"})),
        )
        .await?;
    let b_client = format!("magic-dnsd/{}", b_id.to_ascii_lowercase());
    let deadline = Instant::now() + Duration::from_secs(20);
    while stack.nats_clients().await?.contains(&b_client) {
        ensure!(
            Instant::now() < deadline,
            "isolated node-b still on NATS after 20 s"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Past async-nats' reconnect attempts: still out.
    tokio::time::sleep(Duration::from_secs(8)).await;
    ensure!(
        !stack.nats_clients().await?.contains(&b_client),
        "isolated node-b reconnected to NATS"
    );
    ensure!(
        stack
            .nats_clients()
            .await?
            .contains(&format!("magic-dnsd/{}", a_id.to_ascii_lowercase())),
        "node-a lost NATS when node-b was isolated"
    );

    // Back to normal for whoever reuses the stack (benchmark scenario 4).
    stack
        .api(
            reqwest::Method::POST,
            &format!("nodes/{b_id}/reactivate"),
            None,
        )
        .await?;
    Ok(())
}
