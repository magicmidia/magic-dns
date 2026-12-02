//! `magic-dns-cli` (docs/04 §2): local mode talks to the daemon admin API (Unix socket / loopback);
//! remote mode (`--remote`, `--token`) talks to the Control Plane API `/api/v1`.

use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use magic_dns_cli::local::{self, Target};
use magic_dns_cli::remote::Remote;
use magic_dns_cli::{CliError, exit};
use magic_dns_proto::v1::{
    CacheFlushRequest, DiagTraceRequest, FilterStatsRequest, FilterTestRequest, ForceSyncRequest,
    ListRecordsRequest, ListZonesRequest, StatusRequest, StreamQueryLogsRequest,
};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(name = "magic-dns-cli", version, about = "MagicDNS administration CLI")]
struct Cli {
    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = Format::Table)]
    format: Format,
    /// Print nothing on success (exit code only).
    #[arg(long, short, global = true)]
    quiet: bool,
    /// Daemon Unix socket (default /run/magic-dns/daemon.sock).
    #[arg(long, global = true)]
    socket: Option<String>,
    /// Daemon admin API over loopback TCP (e.g. 127.0.0.1:5380).
    #[arg(long, global = true, env = "MAGICDNS_ADMIN")]
    admin: Option<String>,
    /// Control Plane URL for remote mode (e.g. `https://dns-ctrl.corp.local`).
    #[arg(long, global = true, env = "MAGICDNS_REMOTE")]
    remote: Option<String>,
    /// API token for remote mode.
    #[arg(long, global = true, env = "MAGICDNS_TOKEN", hide_env_values = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Table,
    Json,
    Yaml,
    Plain,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Daemon status and counters (local).
    Status {
        /// Refresh every second.
        #[arg(long)]
        watch: bool,
    },
    /// Zones (local listing, or the Control Plane with --remote).
    #[command(subcommand)]
    Zone(ZoneCmd),
    /// Records.
    #[command(subcommand)]
    Record(RecordCmd),
    /// Replication.
    #[command(subcommand)]
    Sync(SyncCmd),
    /// Answer cache.
    #[command(subcommand)]
    Cache(CacheCmd),
    /// Filtering (local engine, or the Control Plane simulator with --remote).
    #[command(subcommand)]
    Filter(FilterCmd),
    /// Nodes (remote).
    #[command(subcommand)]
    Node(NodeCmd),
    /// Incident Center (remote).
    #[command(subcommand)]
    Incident(IncidentCmd),
    /// Query logs (local live tail).
    #[command(subcommand)]
    Logs(LogsCmd),
    /// Diagnostics.
    #[command(subcommand)]
    Diag(DiagCmd),
    /// Shell completion script.
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Subcommand)]
enum ZoneCmd {
    List,
    Add {
        name: String,
        /// Primary name server (SOA MNAME).
        #[arg(long)]
        ns: String,
        /// Administrator e-mail (SOA RNAME).
        #[arg(long)]
        email: String,
    },
    Delete {
        zone: String,
    },
    /// Imports a zone file (preview first; `--yes` applies without asking).
    Import {
        zone: String,
        file: std::path::PathBuf,
        #[arg(long, default_value = "bind", value_parser = ["bind", "json", "yaml"])]
        format: String,
        #[arg(long)]
        yes: bool,
    },
    /// Prints the zone in BIND, JSON or YAML form.
    Export {
        zone: String,
        #[arg(long, default_value = "bind", value_parser = ["bind", "json", "yaml"])]
        format: String,
    },
    /// Publishes a new revision with the records of revision `--serial`.
    Rollback {
        zone: String,
        #[arg(long)]
        serial: u64,
    },
}

#[derive(Debug, Subcommand)]
enum RecordCmd {
    List {
        zone: String,
        #[arg(long = "type")]
        rtype: Option<String>,
        /// Local view index (`zone list` shows it; 0 = default). Ignored with --remote.
        #[arg(long, default_value_t = 0)]
        view: u16,
    },
    Add {
        zone: String,
        name: String,
        #[arg(value_name = "TYPE")]
        rtype: String,
        content: String,
        #[arg(long)]
        ttl: Option<u32>,
        #[arg(long)]
        priority: Option<u32>,
    },
    Delete {
        zone: String,
        name: String,
        #[arg(value_name = "TYPE")]
        rtype: String,
        content: String,
    },
}

#[derive(Debug, Subcommand)]
enum SyncCmd {
    Status {
        #[arg(long)]
        zone: Option<String>,
    },
    Force {
        /// Remote: resync this node through the Control Plane.
        #[arg(long)]
        node: Option<String>,
        /// Local: re-download every zone instead of catching up.
        #[arg(long)]
        full_snapshot: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CacheCmd {
    Stats,
    Flush {
        #[arg(long, conflicts_with = "all")]
        domain: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FilterCmd {
    /// Which policy/rule/list decides a domain for a client (docs/10).
    Test {
        domain: String,
        #[arg(long, default_value = "127.0.0.1")]
        client: String,
    },
    /// Loaded bundle revision, blocklists and counters (local).
    Stats,
}

#[derive(Debug, Subcommand)]
enum IncidentCmd {
    List {
        /// open | acknowledged | resolved
        #[arg(long)]
        status: Option<String>,
    },
    Ack {
        id: String,
    },
    Resolve {
        id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum LogsCmd {
    /// Streams this node's queries as they are answered (docs/11 §4).
    Tail {
        #[arg(long)]
        rcode: Option<String>,
        /// Client IP or CIDR (IPv4/IPv6).
        #[arg(long)]
        client: Option<String>,
        /// Only blocked queries.
        #[arg(long)]
        blocked: bool,
    },
}

#[derive(Debug, Subcommand)]
enum NodeCmd {
    List,
    Inspect {
        node: String,
    },
    Isolate {
        node: String,
    },
    Reactivate {
        node: String,
    },
    Resync {
        node: String,
    },
    /// Runs the node driver's connection test (exit 4 when it fails).
    TestDriver {
        node: String,
    },
}

#[derive(Debug, Subcommand)]
enum DiagCmd {
    /// Simulates the resolution pipeline for a query (ACL → filter → authoritative → cache → recursion).
    Trace {
        qname: String,
        qtype: String,
        #[arg(long, default_value = "127.0.0.1")]
        client: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(&cli).await {
        Ok(()) => exit::OK,
        Err(e) => {
            eprintln!("error: {e}");
            e.code
        }
    };
    std::process::exit(code);
}

struct Ctx<'a> {
    cli: &'a Cli,
}

impl Ctx<'_> {
    async fn admin(
        &self,
    ) -> Result<
        magic_dns_proto::v1::admin_service_client::AdminServiceClient<tonic::transport::Channel>,
        CliError,
    > {
        local::connect(&Target::resolve(
            self.cli.admin.clone(),
            self.cli.socket.clone(),
        ))
        .await
    }

    fn remote(&self) -> Result<Option<Remote>, CliError> {
        match (&self.cli.remote, &self.cli.token) {
            (Some(url), Some(token)) => Ok(Some(Remote::new(url, token.clone())?)),
            (Some(_), None) => Err(CliError::new(
                exit::GENERIC,
                "--remote needs --token (or MAGICDNS_TOKEN)",
            )),
            _ => Ok(None),
        }
    }

    fn require_remote(&self) -> Result<Remote, CliError> {
        self.remote()?
            .ok_or_else(|| CliError::new(exit::GENERIC, "this command needs --remote and --token"))
    }

    fn print(&self, columns: &[&str], rows: &Value) {
        if !self.cli.quiet {
            print!("{}", render(self.cli.format, columns, rows));
        }
    }
}

fn grpc(e: &tonic::Status) -> CliError {
    local::status_error(e)
}

#[allow(clippy::too_many_lines)] // one flat dispatch table reads better than many tiny functions
async fn run(cli: &Cli) -> Result<(), CliError> {
    let ctx = Ctx { cli };
    match &cli.command {
        Command::Status { watch } => loop {
            let mut admin = ctx.admin().await?;
            let s = admin
                .status(StatusRequest {})
                .await
                .map_err(|e| grpc(&e))?
                .into_inner();
            let c = s.counters.unwrap_or_default();
            ctx.print(&[], &json!({
                "version": s.version, "node_id": s.node_id, "uptime_seconds": s.uptime_seconds,
                "zones": s.zones, "nats_connected": s.nats_connected, "last_sync_unix": s.last_sync_unix,
                "listen": s.listen.join(" "), "queries": c.queries, "noerror": c.noerror,
                "nxdomain": c.nxdomain, "refused": c.refused, "servfail": c.servfail, "dropped": c.dropped,
                "recursion_enabled": s.recursion_enabled, "cache_entries": s.cache_entries,
                "cache_hits": c.cache_hits, "cache_misses": c.cache_misses,
            }));
            if !watch {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        },
        Command::Zone(cmd) => match cmd {
            ZoneCmd::List => {
                if let Some(remote) = ctx.remote()? {
                    // Follow pagination: large installations have more than one page of zones.
                    let mut zones = Vec::new();
                    for number in 1u64.. {
                        let page = remote
                            .get(
                                "/zones",
                                &[("per_page", "200".into()), ("page", number.to_string())],
                            )
                            .await?;
                        zones.extend(page["data"].as_array().cloned().unwrap_or_default());
                        if page["meta"]["last_page"]
                            .as_u64()
                            .is_none_or(|last| number >= last)
                        {
                            break;
                        }
                    }
                    ctx.print(
                        &["name", "type", "serial", "records_count", "dnssec"],
                        &Value::Array(zones),
                    );
                } else {
                    let mut admin = ctx.admin().await?;
                    let zones = admin
                        .list_zones(ListZonesRequest::default())
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .zones;
                    let rows: Vec<Value> = zones.iter().map(|z| json!({"name": z.name, "view": z.view, "serial": z.serial, "rrsets": z.rrsets, "zone_id": z.zone_id})).collect();
                    ctx.print(
                        &["name", "view", "serial", "rrsets", "zone_id"],
                        &Value::Array(rows),
                    );
                }
            }
            ZoneCmd::Add { name, ns, email } => {
                let zone = ctx
                    .require_remote()?
                    .post(
                        "/zones",
                        &json!({"name": name, "soa_primary_ns": ns, "soa_admin_email": email}),
                    )
                    .await?;
                ctx.print(&["name", "serial", "id"], &Value::Array(vec![zone]));
            }
            ZoneCmd::Delete { zone } => {
                ctx.require_remote()?
                    .delete(&format!("/zones/{zone}"))
                    .await?;
            }
            ZoneCmd::Import {
                zone,
                file,
                format,
                yes,
            } => {
                let remote = ctx.require_remote()?;
                let content = std::fs::read_to_string(file).map_err(|e| {
                    CliError::new(exit::VALIDATION, format!("{}: {e}", file.display()))
                })?;
                let path = format!("/zones/{zone}/import");
                let body = |dry_run: bool| json!({"format": format, "content": content, "dry_run": dry_run});
                let preview = remote.post(&path, &body(true)).await?;
                let p = &preview["data"];
                let count = |k: &str| p[k].as_array().map_or(0, Vec::len);
                eprintln!(
                    "{zone}: +{} -{} ~{} ({} warnings)",
                    count("added"),
                    count("removed"),
                    count("changed"),
                    count("warnings")
                );
                for w in p["warnings"].as_array().into_iter().flatten() {
                    eprintln!("  warning: {}", w.as_str().unwrap_or_default());
                }
                if count("added") + count("removed") + count("changed") == 0 {
                    eprintln!("nothing to change");
                    return Ok(());
                }
                if !*yes && !confirm("apply this import?")? {
                    return Err(CliError::new(exit::GENERIC, "import cancelled"));
                }
                let applied = remote.post(&path, &body(false)).await?;
                ctx.print(&["serial"], &Value::Array(vec![applied["data"].clone()]));
            }
            ZoneCmd::Export { zone, format } => {
                let out = ctx
                    .require_remote()?
                    .get(
                        &format!("/zones/{zone}/export"),
                        &[("format", format.clone())],
                    )
                    .await?;
                print!("{}", out["data"]["content"].as_str().unwrap_or_default());
            }
            ZoneCmd::Rollback { zone, serial } => {
                let out = ctx
                    .require_remote()?
                    .post(
                        &format!("/zones/{zone}/rollback"),
                        &json!({"serial": serial}),
                    )
                    .await?;
                ctx.print(
                    &["serial", "restored_from"],
                    &Value::Array(vec![out["data"].clone()]),
                );
            }
        },
        Command::Record(cmd) => match cmd {
            RecordCmd::List { zone, rtype, view } => {
                if let Some(remote) = ctx.remote()? {
                    let mut query = Vec::new();
                    if let Some(t) = rtype {
                        query.push(("filter[type]", t.to_uppercase()));
                    }
                    let list = remote
                        .get(&format!("/zones/{zone}/records"), &query)
                        .await?;
                    ctx.print(
                        &["name", "type", "ttl", "priority", "content", "disabled"],
                        &list["data"],
                    );
                } else {
                    let mut admin = ctx.admin().await?;
                    let req = ListRecordsRequest {
                        zone: zone.clone(),
                        r#type: rtype.clone().unwrap_or_default(),
                        view: u32::from(*view),
                        ..Default::default()
                    };
                    let records = admin
                        .list_records(req)
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .records;
                    let rows: Vec<Value> = records.iter().map(|r| json!({"name": r.name, "type": r.r#type, "ttl": r.ttl, "content": r.content})).collect();
                    ctx.print(&["name", "type", "ttl", "content"], &Value::Array(rows));
                }
            }
            RecordCmd::Add {
                zone,
                name,
                rtype,
                content,
                ttl,
                priority,
            } => {
                let mut body =
                    json!({"type": rtype.to_uppercase(), "name": name, "content": content});
                if let Some(ttl) = ttl {
                    body["ttl"] = json!(ttl);
                }
                if let Some(p) = priority {
                    body["priority"] = json!(p);
                }
                let record = ctx
                    .require_remote()?
                    .post(&format!("/zones/{zone}/records"), &body)
                    .await?;
                ctx.print(
                    &["name", "type", "ttl", "content", "id"],
                    &Value::Array(vec![record]),
                );
            }
            RecordCmd::Delete {
                zone,
                name,
                rtype,
                content,
            } => {
                let remote = ctx.require_remote()?;
                let list = remote
                    .get(
                        &format!("/zones/{zone}/records"),
                        &[("filter[type]", rtype.to_uppercase())],
                    )
                    .await?;
                let wanted = fqdn(name, zone);
                let id = list["data"]
                    .as_array()
                    .and_then(|rows| {
                        rows.iter().find(|r| {
                            r["name"] == wanted
                                && r["content"].as_str().is_some_and(|c| {
                                    c.eq_ignore_ascii_case(content.trim_end_matches('.'))
                                        || c.eq_ignore_ascii_case(content)
                                })
                        })
                    })
                    .and_then(|r| r["id"].as_str())
                    .ok_or_else(|| {
                        CliError::new(
                            exit::VALIDATION,
                            format!("no {rtype} record {wanted} {content}"),
                        )
                    })?;
                remote
                    .delete(&format!("/zones/{zone}/records/{id}"))
                    .await?;
            }
        },
        Command::Sync(cmd) => match cmd {
            SyncCmd::Status { zone } => {
                if let Some(remote) = ctx.remote()? {
                    let query: Vec<(&str, String)> =
                        zone.iter().map(|z| ("filter[zone]", z.clone())).collect();
                    let status = remote.get("/sync/status", &query).await?;
                    let mut rows = Vec::new();
                    for z in status["data"].as_array().into_iter().flatten() {
                        for n in z["nodes"].as_array().into_iter().flatten() {
                            rows.push(json!({"zone": z["zone"], "zone_serial": z["zone_serial"], "node": n["node"], "synced_serial": n["synced_serial"], "status": n["status"]}));
                        }
                    }
                    ctx.print(
                        &["zone", "zone_serial", "node", "synced_serial", "status"],
                        &Value::Array(rows),
                    );
                } else {
                    let mut admin = ctx.admin().await?;
                    let zones = admin
                        .list_zones(ListZonesRequest::default())
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .zones;
                    let rows: Vec<Value> = zones
                        .iter()
                        .filter(|z| {
                            zone.as_ref().is_none_or(|w| {
                                z.name.trim_end_matches('.') == w.trim_end_matches('.')
                            })
                        })
                        .map(|z| json!({"zone": z.name, "local_serial": z.serial}))
                        .collect();
                    ctx.print(&["zone", "local_serial"], &Value::Array(rows));
                }
            }
            SyncCmd::Force {
                node,
                full_snapshot,
            } => {
                if let Some(node) = node {
                    ctx.require_remote()?
                        .post(&format!("/nodes/{node}/resync"), &json!({}))
                        .await?;
                } else {
                    let mut admin = ctx.admin().await?;
                    let accepted = admin
                        .force_sync(ForceSyncRequest {
                            full_snapshot: *full_snapshot,
                        })
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .accepted;
                    if !accepted {
                        return Err(CliError::new(
                            exit::SYNC,
                            "node is not registered with a Control Plane",
                        ));
                    }
                }
            }
        },
        Command::Cache(cmd) => {
            let mut admin = ctx.admin().await?;
            match cmd {
                CacheCmd::Stats => {
                    let s = admin
                        .status(StatusRequest {})
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner();
                    let c = s.counters.unwrap_or_default();
                    let lookups = c.cache_hits + c.cache_misses;
                    #[allow(clippy::cast_precision_loss)] // display ratio only
                    let hit_ratio = if lookups == 0 {
                        0.0
                    } else {
                        c.cache_hits as f64 / lookups as f64
                    };
                    ctx.print(
                        &[],
                        &json!({
                            "recursion_enabled": s.recursion_enabled, "entries": s.cache_entries,
                            "hits": c.cache_hits, "misses": c.cache_misses, "hit_ratio": hit_ratio,
                        }),
                    );
                }
                CacheCmd::Flush { domain, all: _ } => {
                    let removed = admin
                        .cache_flush(CacheFlushRequest {
                            domain: domain.clone().unwrap_or_default(),
                        })
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .entries_removed;
                    ctx.print(&[], &json!({"entries_removed": removed}));
                }
            }
        }
        Command::Filter(cmd) => {
            match cmd {
                FilterCmd::Test { domain, client } => {
                    if let Some(remote) = ctx.remote()? {
                        let result = remote
                            .post(
                                "/filtering/test",
                                &json!({"domain": domain, "client": client}),
                            )
                            .await?;
                        ctx.print(&[], &result);
                    } else {
                        let r = ctx
                            .admin()
                            .await?
                            .filter_test(FilterTestRequest {
                                domain: domain.clone(),
                                client: client.clone(),
                            })
                            .await
                            .map_err(|e| grpc(&e))?
                            .into_inner();
                        ctx.print(&[], &json!({
                        "action": r.action, "policy": r.policy_name, "source": r.source_kind,
                        "detail": r.detail, "block_mode": r.block_mode, "revision": r.revision,
                    }));
                    }
                }
                FilterCmd::Stats => {
                    let r = ctx
                        .admin()
                        .await?
                        .filter_stats(FilterStatsRequest {})
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner();
                    let lists: Vec<_> = r
                        .blocklists
                        .iter()
                        .map(|l| json!({"id": l.id, "entries": l.entries, "sha256": l.sha256}))
                        .collect();
                    ctx.print(
                        &[],
                        &json!({
                            "revision": r.revision, "policies": r.policies, "blocked": r.blocked,
                            "rewritten": r.rewritten, "blocklists": lists, "warnings": r.warnings,
                        }),
                    );
                }
            }
        }
        Command::Incident(cmd) => {
            let remote = ctx.require_remote()?;
            match cmd {
                IncidentCmd::List { status } => {
                    let query: Vec<(&str, String)> = status
                        .iter()
                        .map(|s| ("filter[status]", s.clone()))
                        .collect();
                    let incidents = remote.get("/incidents", &query).await?;
                    let rows: Vec<_> = incidents
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|i| {
                            json!({
                                "id": i["id"], "severity": i["severity"], "status": i["status"],
                                "category": i["category"], "title": i["title"], "created_at": i["created_at"],
                            })
                        })
                        .collect();
                    ctx.print(
                        &[
                            "id",
                            "severity",
                            "status",
                            "category",
                            "title",
                            "created_at",
                        ],
                        &json!(rows),
                    );
                }
                IncidentCmd::Ack { id } => {
                    let incident = remote
                        .post(&format!("/incidents/{id}/ack"), &json!({}))
                        .await?;
                    ctx.print(&[], &incident);
                }
                IncidentCmd::Resolve { id, note } => {
                    let incident = remote
                        .post(
                            &format!("/incidents/{id}/resolve"),
                            &json!({ "note": note }),
                        )
                        .await?;
                    ctx.print(&[], &incident);
                }
            }
        }
        Command::Logs(LogsCmd::Tail {
            rcode,
            client,
            blocked,
        }) => {
            let mut stream = ctx
                .admin()
                .await?
                .stream_query_logs(StreamQueryLogsRequest {
                    rcode: rcode.clone().unwrap_or_default(),
                    client_cidr: client.clone().unwrap_or_default(),
                    blocked_only: *blocked,
                })
                .await
                .map_err(|e| grpc(&e))?
                .into_inner();
            while let Some(log) = stream.message().await.map_err(|e| grpc(&e))? {
                let ip = match log.client_ip.len() {
                    4 => <[u8; 4]>::try_from(log.client_ip.as_slice())
                        .map(|a| std::net::IpAddr::from(a).to_string())
                        .unwrap_or_default(),
                    16 => <[u8; 16]>::try_from(log.client_ip.as_slice())
                        .map(|a| std::net::IpAddr::from(a).to_string())
                        .unwrap_or_default(),
                    _ => "-".into(),
                };
                ctx.print(&[], &json!({
                    "time_us": log.logged_at_us, "client": ip, "protocol": log.protocol, "type": log.qtype,
                    "qname": log.qname, "rcode": log.rcode, "source": log.source,
                    "latency_us": log.latency_us, "rule": log.matched_rule,
                }));
            }
        }
        Command::Node(cmd) => {
            let remote = ctx.require_remote()?;
            match cmd {
                NodeCmd::List => {
                    let nodes = remote.get("/nodes", &[]).await?;
                    let rows: Vec<Value> = nodes["data"].as_array().into_iter().flatten().map(|n| json!({"name": n["name"], "status": n["status"], "cluster": n["cluster"]["name"], "version": n["version"], "zones": format!("{}/{}", n["zones_synced"], n["zones_total"]), "last_heartbeat_at": n["last_heartbeat_at"]})).collect();
                    ctx.print(
                        &[
                            "name",
                            "status",
                            "cluster",
                            "version",
                            "zones",
                            "last_heartbeat_at",
                        ],
                        &Value::Array(rows),
                    );
                }
                NodeCmd::Inspect { node } => {
                    let n = remote.get(&format!("/nodes/{node}"), &[]).await?;
                    ctx.print(
                        &["zone", "synced_serial", "zone_serial", "status", "lag_ms"],
                        &n["zones"],
                    );
                }
                NodeCmd::Isolate { node } => {
                    let n = remote
                        .post(&format!("/nodes/{node}/isolate"), &json!({}))
                        .await?;
                    ctx.print(&["name", "status"], &Value::Array(vec![n]));
                }
                NodeCmd::Reactivate { node } => {
                    let n = remote
                        .post(&format!("/nodes/{node}/reactivate"), &json!({}))
                        .await?;
                    ctx.print(&["name", "status"], &Value::Array(vec![n]));
                }
                NodeCmd::Resync { node } => {
                    remote
                        .post(&format!("/nodes/{node}/resync"), &json!({}))
                        .await?;
                }
                NodeCmd::TestDriver { node } => {
                    let r = remote
                        .post(&format!("/nodes/{node}/test"), &json!({}))
                        .await?;
                    let r = if r["data"].is_object() {
                        r["data"].clone()
                    } else {
                        r
                    };
                    ctx.print(
                        &["ok", "version", "latency_ms", "message"],
                        &Value::Array(vec![r.clone()]),
                    );
                    if r["ok"] != Value::Bool(true) {
                        return Err(CliError::new(
                            exit::SYNC,
                            r["message"]
                                .as_str()
                                .unwrap_or("driver test failed")
                                .to_owned(),
                        ));
                    }
                }
            }
        }
        Command::Diag(DiagCmd::Trace {
            qname,
            qtype,
            client,
        }) => {
            let mut admin = ctx.admin().await?;
            let t = admin
                .diag_trace(DiagTraceRequest {
                    qname: qname.clone(),
                    qtype: qtype.clone(),
                    client: client.clone(),
                })
                .await
                .map_err(|e| grpc(&e))?
                .into_inner();
            let mut rows: Vec<Value> = t
                .steps
                .iter()
                .map(|s| json!({"stage": s.stage, "detail": s.outcome}))
                .collect();
            rows.push(json!({"stage": "result", "detail": format!("{} aa={} {}µs", t.rcode, t.authoritative, t.latency_us)}));
            for r in t.answers.iter().chain(&t.authority) {
                rows.push(json!({"stage": "record", "detail": format!("{} {} {} {}", r.name, r.ttl, r.r#type, r.content)}));
            }
            ctx.print(&["stage", "detail"], &Value::Array(rows));
        }
        Command::Completions { shell } => {
            clap_complete::generate(
                *shell,
                &mut Cli::command(),
                "magic-dns-cli",
                &mut std::io::stdout(),
            );
        }
    }
    Ok(())
}

/// Relative owner name in `zone` → FQDN with trailing dot ("@" = apex).
fn fqdn(name: &str, zone: &str) -> String {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    match name.trim() {
        "@" | "" => format!("{zone}."),
        n if n.ends_with('.') => n.to_ascii_lowercase(),
        n => format!("{}.{zone}.", n.to_ascii_lowercase()),
    }
}

fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Renders rows (array of objects) or a single object (key/value) in the chosen format.
fn render(format: Format, columns: &[&str], data: &Value) -> String {
    match format {
        Format::Json => format!(
            "{}\n",
            serde_json::to_string_pretty(data).unwrap_or_default()
        ),
        Format::Yaml => serde_yaml::to_string(data).unwrap_or_default(),
        Format::Plain | Format::Table => {
            let rows: Vec<Vec<String>> = match data {
                Value::Array(items) => items
                    .iter()
                    .map(|r| columns.iter().map(|c| cell(&r[*c])).collect())
                    .collect(),
                Value::Object(map) => map.iter().map(|(k, v)| vec![k.clone(), cell(v)]).collect(),
                other => vec![vec![cell(other)]],
            };
            if matches!(format, Format::Plain) {
                return rows.iter().fold(String::new(), |mut out, r| {
                    out.push_str(&r.join("\t"));
                    out.push('\n');
                    out
                });
            }
            let mut table = comfy_table::Table::new();
            table.load_preset(comfy_table::presets::UTF8_BORDERS_ONLY);
            if data.is_array() {
                table.set_header(columns.iter().map(|c| c.to_uppercase()));
            }
            for r in rows {
                table.add_row(r);
            }
            format!("{table}\n")
        }
    }
}

/// Interactive yes/no on stderr (no default yes: destructive steps need an explicit answer).
fn confirm(question: &str) -> Result<bool, CliError> {
    use std::io::{BufRead, Write};
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::new(exit::GENERIC, e.to_string()))?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "s" | "sim"))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_names_resolve_against_the_zone() {
        assert_eq!(fqdn("@", "corp.test"), "corp.test.");
        assert_eq!(fqdn("API", "corp.test."), "api.corp.test.");
        assert_eq!(fqdn("x.other.net.", "corp.test"), "x.other.net.");
    }

    #[test]
    fn renders_plain_and_json() {
        let rows = json!([{"name": "a.", "serial": 1}]);
        assert_eq!(render(Format::Plain, &["name", "serial"], &rows), "a.\t1\n");
        assert!(render(Format::Json, &["name"], &rows).contains("\"serial\": 1"));
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
