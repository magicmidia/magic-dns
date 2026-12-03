//! E2E sync (docs/16 B13) against the stack of `deploy/dev/e2e/compose.yaml`: Control Plane → gateway →
//! NATS (auth callout) → two magic-dnsd nodes in two clusters. Skipped unless `MAGICDNS_E2E=1`.
//!
//! ```text
//! docker compose -f deploy/dev/e2e/compose.yaml up -d --build --wait
//! MAGICDNS_E2E=1 cargo test -p magic-dnsd --test e2e_sync
//! ```
//!
//! Endpoints (defaults = the compose's published ports): `MAGICDNS_E2E_CP` (`http://127.0.0.1:18000`),
//! `MAGICDNS_E2E_NATS_MONITOR` (`http://127.0.0.1:18222`), `MAGICDNS_E2E_NATS` (`tls://localhost:14222`),
//! `MAGICDNS_E2E_NODE_A`/`_NODE_B` (`127.0.0.1:15301`/`15302`) and `MAGICDNS_E2E_SEED`
//! (`deploy/dev/e2e/out/seed.json`, written by `php artisan magicdns:e2e:seed`; node-a's mTLS files are
//! next to it in `node-a/`).

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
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
/// Fixed in the compose: node-a is the primary of node-b's secondary zone (IXFR between the nodes).
const NODE_A_IP: &str = "10.89.54.201";
const NODE_B_IP: &str = "10.89.54.202";

struct Stack {
    http: reqwest::Client,
    cp: String,
    nats_monitor: String,
    nats: String,
    node_a: SocketAddr,
    node_b: SocketAddr,
    seed: Value,
    /// `deploy/dev/e2e/out`: the seed and each node's mTLS files.
    out: PathBuf,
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

    /// Messages of the system log lines a node shipped (newest first) matching `q`.
    async fn node_logs(&self, node_id: &str, q: &str) -> anyhow::Result<Vec<String>> {
        let rows = self
            .api(
                reqwest::Method::GET,
                &format!(
                    "system-logs?sources%5B%5D=node:{node_id}&q={}",
                    q.replace(' ', "%20")
                ),
                None,
            )
            .await?;
        Ok(rows["rows"]
            .as_array()
            .map(|all| {
                all.iter()
                    .filter_map(|r| r["message"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn cluster(&self, name: &str) -> Value {
        self.seed["clusters"][name].clone()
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

/// One A query to `server`.
async fn query_a(server: SocketAddr, name: &str) -> anyhow::Result<Message> {
    let mut m = Message::new(0x4e2e, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(&m.to_vec()?, server).await?;
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    Ok(Message::from_vec(&buf[..n])?)
}

/// The A addresses a node answers for `name` (empty: NXDOMAIN, REFUSED or no data).
async fn lookup_a(server: SocketAddr, name: &str) -> anyhow::Result<Vec<String>> {
    Ok(query_a(server, name)
        .await?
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
    wait_answer_within(server, name, expected, PROPAGATION).await
}

async fn wait_answer_within(
    server: SocketAddr,
    name: &str,
    expected: &[&str],
    within: Duration,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + within;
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

/// Polls `check` every 500 ms until it holds (within `within`).
async fn eventually<F, Fut>(what: &str, within: Duration, mut check: F) -> anyhow::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<bool>>,
{
    let deadline = Instant::now() + within;
    loop {
        if check().await.unwrap_or(false) {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "{what}: not after {within:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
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

/// B2: moving the zone's cluster binding moves it from node-a to node-b, and back.
async fn binding_moves_the_zone(stack: &Stack, bound: &str, app: &str) -> anyhow::Result<()> {
    for (to, serves, not) in [
        ("e2e-b", stack.node_b, stack.node_a),
        ("e2e-a", stack.node_a, stack.node_b),
    ] {
        stack
            .api(
                reqwest::Method::PUT,
                &format!("zones/{bound}"),
                Some(json!({"cluster_ids": [stack.cluster(to)]})),
            )
            .await?;
        wait_answer(serves, app, &["192.0.2.20"]).await?;
        wait_answer(not, app, &[]).await?;
    }
    Ok(())
}

/// B3: an ACL set for node-b in the Control Plane reaches it without a restart; removing it restores
/// the answers.
async fn node_config_applies(stack: &Stack, b_id: &str, www: &str) -> anyhow::Result<()> {
    let scope = format!("node:{b_id}");
    stack
        .api(
            reqwest::Method::PUT,
            "settings/node-config/acl",
            Some(json!({"scope": scope, "config": {"allow": [], "deny": ["0.0.0.0/0", "::/0"]}})),
        )
        .await?;
    let node_b = stack.node_b;
    eventually("node-b refusing with the ACL", PROPAGATION, || async move {
        Ok(query_a(node_b, www).await?.metadata.response_code == ResponseCode::Refused)
    })
    .await?;
    stack
        .api(
            reqwest::Method::DELETE,
            "settings/node-config/acl",
            Some(json!({"scope": scope})),
        )
        .await?;
    wait_answer(stack.node_b, www, &["192.0.2.10"]).await
}

/// A2: a secondary zone on node-b (cluster e2e-b) pulls from node-a (primary, cluster e2e-a): AXFR first,
/// then only the diff (IXFR) after a change, triggered by node-a's NOTIFY.
async fn ixfr_between_nodes(stack: &Stack, run: u64, b_id: &str) -> anyhow::Result<()> {
    use reqwest::Method;
    // Same zone name in another view; node-b picks the view by the NOTIFY sender, so it matches node-a.
    let view = "e2e-secondary";
    if stack
        .api(Method::GET, &format!("views/{view}"), None)
        .await
        .is_err()
    {
        stack
            .api(
                Method::POST,
                "views",
                Some(json!({"name": view, "match_cidrs": [format!("{NODE_A_IP}/32")]})),
            )
            .await?;
    }
    let name = format!("ixfr-{run}.e2e.test.");
    let id = |v: &Value| v["data"]["id"].as_str().unwrap_or_default().to_owned();
    let primary = id(&stack
        .api(
            Method::POST,
            "zones",
            Some(
                json!({"name": name, "soa_primary_ns": format!("ns1.{name}"),
                "soa_admin_email": "hostmaster@e2e.test", "cluster_ids": [stack.cluster("e2e-a")]}),
            ),
        )
        .await?);
    stack
        .api(
            Method::PUT,
            &format!("zones/{primary}/transfer"),
            Some(
                json!({"transfer_allow": [format!("{NODE_B_IP}/32")], "also_notify": [NODE_B_IP]}),
            ),
        )
        .await?;
    let secondary = id(&stack
        .api(
            Method::POST,
            "zones",
            Some(
                json!({"name": name, "type": "slave", "masters": [NODE_A_IP], "view": view,
                "cluster_ids": [stack.cluster("e2e-b")]}),
            ),
        )
        .await?);
    let zone = name.trim_end_matches('.');
    let logged = |kind: &str, to: Option<u64>| {
        let (q, tail) = (
            format!("{kind} {zone}"),
            to.map_or_else(|| " ok".to_owned(), |s| format!("→{s} ok")),
        );
        async move {
            Ok(stack
                .node_logs(b_id, &q)
                .await?
                .iter()
                .any(|m| m.ends_with(&tail)))
        }
    };
    eventually(
        "node-b AXFR of the new secondary",
        Duration::from_secs(30),
        || logged("axfr", None),
    )
    .await?;
    stack
        .api(
            Method::POST,
            &format!("zones/{primary}/records"),
            Some(json!({"type": "A", "name": "www", "content": "192.0.2.40", "ttl": 60})),
        )
        .await?;
    let serial = stack
        .api(Method::GET, &format!("zones/{primary}"), None)
        .await?["data"]["serial"]
        .as_u64()
        .context("primary serial")?;
    eventually(
        "node-b IXFR to the new serial",
        Duration::from_secs(30),
        || logged("ixfr", Some(serial)),
    )
    .await?;
    for zone in [secondary, primary] {
        stack
            .api(Method::DELETE, &format!("zones/{zone}"), None)
            .await?;
    }
    Ok(())
}

/// B2: connected with node-a's own certificate, subscribing to node-b's commands and publishing a zone
/// delta are both refused by the NATS server (the auth callout grants only node-a's subjects).
async fn nats_refuses_foreign_subjects(stack: &Stack, b_id: &str) -> anyhow::Result<()> {
    let dir = stack.out.join("node-a");
    let (tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
    let client = async_nats::ConnectOptions::new()
        .name("e2e-intruder")
        .event_callback(move |event| {
            let tx = tx.clone();
            async move {
                if let async_nats::Event::ServerError(e) = event {
                    let _ = tx.send(e.to_string().to_ascii_lowercase());
                }
            }
        })
        .require_tls(true)
        .add_root_certificates(dir.join("ca.pem"))
        .add_client_certificate(dir.join("node.pem"), dir.join("node.key"))
        .connect(&stack.nats)
        .await
        .with_context(|| format!("NATS {} as node-a", stack.nats))?;
    let _foreign = client
        .subscribe(format!("magicdns.node.{b_id}.command"))
        .await?;
    client
        .publish("magicdns.zone.delta", "forged".into())
        .await?;
    client.flush().await?;
    let mut seen = Vec::new();
    while seen.len() < 2 {
        let error = tokio::time::timeout(Duration::from_secs(5), errors.recv())
            .await
            .with_context(|| format!("permission errors so far: {seen:?}"))?
            .context("event stream closed")?;
        seen.push(error);
    }
    for what in ["subscription", "publish"] {
        ensure!(
            seen.iter()
                .any(|e| e.contains("permissions violation") && e.contains(what)),
            "no {what} violation in {seen:?}"
        );
    }
    Ok(())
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
        nats: env_or("MAGICDNS_E2E_NATS", "tls://localhost:14222"),
        node_a: env_or("MAGICDNS_E2E_NODE_A", "127.0.0.1:15301").parse()?,
        node_b: env_or("MAGICDNS_E2E_NODE_B", "127.0.0.1:15302").parse()?,
        seed: serde_json::from_str(
            &std::fs::read_to_string(&seed_path).with_context(|| format!("seed {seed_path}"))?,
        )?,
        out: PathBuf::from(&seed_path)
            .parent()
            .map(PathBuf::from)
            .unwrap_or_default(),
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

    binding_moves_the_zone(&stack, &bound, &app).await?;
    node_config_applies(&stack, &b_id, &www).await?;
    ixfr_between_nodes(&stack, run, &b_id).await?;
    nats_refuses_foreign_subjects(&stack, &b_id).await?;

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

    // A change made while node-b is out reaches node-a only...
    let late = format!("late-{run}.{open}");
    stack
        .api(
            reqwest::Method::POST,
            &format!("zones/{open}/records"),
            Some(json!({"type": "A", "name": format!("late-{run}"), "content": "192.0.2.50", "ttl": 60})),
        )
        .await?;
    wait_answer(stack.node_a, &late, &["192.0.2.50"]).await?;
    ensure!(
        lookup_a(stack.node_b, &late).await?.is_empty(),
        "isolated node-b got a change"
    );

    // ...and node-b catches up once reactivated (also back to normal for whoever reuses the stack).
    stack
        .api(
            reqwest::Method::POST,
            &format!("nodes/{b_id}/reactivate"),
            None,
        )
        .await?;
    wait_answer_within(
        stack.node_b,
        &late,
        &["192.0.2.50"],
        Duration::from_secs(60),
    )
    .await?;
    Ok(())
}
