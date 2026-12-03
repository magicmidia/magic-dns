//! `magic-dns-cli` (docs/04 §2): local mode talks to the daemon admin API (Unix socket / loopback);
//! remote mode (`--remote`, `--token`) talks to the Control Plane API `/api/v1`.

use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use magic_dns_cli::local::{self, Target};
use magic_dns_cli::remote::Remote;
use magic_dns_cli::{CliError, exit};
use magic_dns_proto::v1::{
    CacheFlushRequest, DiagTraceRequest, FilterStatsRequest, FilterTestRequest, ForceSyncRequest,
    ListRecordsRequest, ListZonesRequest, ReloadRequest, StatusRequest, StreamQueryLogsRequest,
    ZoneDumpRequest,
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
    /// Debug log on stderr (target and time of each call); `-vv` also prints bodies.
    #[arg(long, short, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Remote mode: node targeted by `status`, `cache`, `sync` and `filter stats`.
    #[arg(long = "node", id = "target_node", global = true)]
    target_node: Option<String>,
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
    /// Health checks (local daemon, or every node with --remote --all-nodes).
    #[command(subcommand)]
    Health(HealthCmd),
    /// Re-reads magic-dnsd.toml without restarting (local).
    Reload,
    /// Shell completion script.
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Subcommand)]
enum HealthCmd {
    /// Exit 0 when healthy, 4 otherwise.
    Check {
        /// Remote: every node of the Control Plane.
        #[arg(long)]
        all_nodes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ZoneType {
    Native,
    /// Native zone with transfers on (needs --transfer-allow).
    Master,
    Slave,
    Forward,
    Stub,
}

#[derive(Debug, Subcommand)]
enum ZoneCmd {
    List {
        /// Only zones of this view (name).
        #[arg(long)]
        view: Option<String>,
    },
    Add {
        name: String,
        #[arg(long = "type", value_enum, default_value_t = ZoneType::Native)]
        kind: ZoneType,
        /// Sign the zone (native/master).
        #[arg(long)]
        dnssec: bool,
        /// View (name); default `default`.
        #[arg(long)]
        view: Option<String>,
        /// Primaries of slave/stub zones (comma-separated).
        #[arg(long, value_delimiter = ',')]
        masters: Vec<String>,
        /// Destinations of forward zones (comma-separated).
        #[arg(long, value_delimiter = ',')]
        forwarders: Vec<String>,
        /// Networks allowed to transfer the zone (comma-separated CIDRs).
        #[arg(long, value_delimiter = ',')]
        transfer_allow: Vec<String>,
        /// TSIG key (name or id).
        #[arg(long)]
        tsig: Option<String>,
        /// Clusters that serve the zone (comma-separated; default all).
        #[arg(long, value_delimiter = ',')]
        clusters: Vec<String>,
        /// Primary name server (SOA MNAME).
        #[arg(long)]
        ns: Option<String>,
        /// Administrator e-mail (SOA RNAME).
        #[arg(long)]
        email: Option<String>,
    },
    /// Prints a zone as served by the local node, in BIND format.
    Dump {
        zone: String,
        #[arg(long)]
        view: Option<String>,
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
    /// Local, or the node given with --remote --node (resync through the Control Plane).
    Force {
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
    /// Blocklists (remote).
    #[command(subcommand)]
    Blocklist(BlocklistCmd),
    /// Filtering rules (remote).
    #[command(subcommand)]
    Rule(RuleCmd),
}

#[derive(Debug, Subcommand)]
enum BlocklistCmd {
    /// Downloads one list again, or every list with --all.
    Update {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RuleAction {
    Allow,
    Deny,
    Rewrite,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MatchType {
    Exact,
    Wildcard,
    Regex,
}

#[derive(Debug, Subcommand)]
enum RuleCmd {
    Add {
        pattern: String,
        #[arg(long, value_enum)]
        action: RuleAction,
        #[arg(long = "type", value_enum)]
        match_type: MatchType,
        /// Rewrite target (with --action rewrite).
        #[arg(long, required_if_eq("action", "rewrite"))]
        target: Option<String>,
        /// Policy id (default: global rules).
        #[arg(long)]
        policy: Option<String>,
    },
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
        /// Recorded in the audit log and the incident timeline.
        #[arg(long)]
        reason: Option<String>,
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
    magic_dns_cli::set_verbosity(cli.verbose);
    let started = std::time::Instant::now();
    let result = run(&cli).await;
    magic_dns_cli::debug(1, || {
        format!("done in {} ms", started.elapsed().as_millis())
    });
    let code = match result {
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

    /// `--node` in remote mode → `(api, node)`. In local mode `--node` may only name this node.
    async fn remote_node(&self) -> Result<Option<(Remote, String)>, CliError> {
        let Some(node) = &self.cli.target_node else {
            return Ok(None);
        };
        if let Some(remote) = self.remote()? {
            return Ok(Some((remote, node.clone())));
        }
        let local = self
            .admin()
            .await?
            .status(StatusRequest {})
            .await
            .map_err(|e| grpc(&e))?
            .into_inner()
            .node_id;
        if *node == local {
            return Ok(None);
        }
        Err(CliError::new(
            exit::VALIDATION,
            format!(
                "--node {node} is not this node ({local}); use --remote <url> --token <t> to reach other nodes"
            ),
        ))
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
            if let Some((remote, node)) = ctx.remote_node().await? {
                let n = remote.get(&format!("/nodes/{node}"), &[]).await?;
                ctx.print(&[], &node_summary(&n));
                if !watch {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            let mut admin = ctx.admin().await?;
            let s = admin
                .status(StatusRequest {})
                .await
                .map_err(|e| grpc(&e))?
                .into_inner();
            let c = s.counters.unwrap_or_default();
            let m = s.metrics.clone().unwrap_or_default();
            let alerts: Vec<String> = s
                .alerts
                .iter()
                .map(|a| format!("[{}] {} {}: {}", a.severity, a.kind, a.subject, a.message))
                .collect();
            ctx.print(&[], &json!({
                "version": s.version, "node_id": s.node_id, "uptime_seconds": s.uptime_seconds,
                "cluster_id": s.cluster_id, "config_source": s.config_source,
                "config_revision": s.config_revision,
                "zones": s.zones, "nats_connected": s.nats_connected, "last_sync_unix": s.last_sync_unix,
                "listen": s.listen.join(" "), "queries": c.queries, "noerror": c.noerror,
                "nxdomain": c.nxdomain, "refused": c.refused, "servfail": c.servfail, "dropped": c.dropped,
                "recursion_enabled": s.recursion_enabled, "cache_entries": s.cache_entries,
                "cache_hits": c.cache_hits, "cache_misses": c.cache_misses,
                "qps": m.qps, "qps_ipv4": m.qps_ipv4, "qps_ipv6": m.qps_ipv6,
                "latency_p50_us": m.latency_p50_us, "latency_p99_us": m.latency_p99_us,
                "cpu_percent": m.cpu_percent, "rss_bytes": m.rss_bytes, "io_backend": m.io_backend,
                "alerts": alerts,
            }));
            if !watch {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        },
        Command::Zone(cmd) => match cmd {
            ZoneCmd::List { view } => {
                if let Some(remote) = ctx.remote()? {
                    // Follow pagination: large installations have more than one page of zones.
                    let mut zones = Vec::new();
                    for number in 1u64.. {
                        let mut query =
                            vec![("per_page", "200".into()), ("page", number.to_string())];
                        if let Some(v) = view {
                            query.push(("filter[view]", v.clone()));
                        }
                        let page = remote.get("/zones", &query).await?;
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
                        .list_zones(ListZonesRequest {
                            view: view.clone().unwrap_or_default(),
                        })
                        .await
                        .map_err(|e| grpc(&e))?
                        .into_inner()
                        .zones;
                    let rows: Vec<Value> = zones.iter().map(|z| json!({"name": z.name, "type": z.r#type, "view": z.view_name, "serial": z.serial, "rrsets": z.rrsets, "zone_id": z.zone_id})).collect();
                    ctx.print(
                        &["name", "type", "view", "serial", "rrsets", "zone_id"],
                        &Value::Array(rows),
                    );
                }
            }
            ZoneCmd::Add { .. } => {
                let body = zone_add_body(cmd)?;
                let zone = ctx.require_remote()?.post("/zones", &body).await?;
                ctx.print(&["name", "type", "serial", "id"], &Value::Array(vec![zone]));
            }
            ZoneCmd::Dump { zone, view } => {
                let mut stream = ctx
                    .admin()
                    .await?
                    .zone_dump(ZoneDumpRequest {
                        zone: zone.clone(),
                        view_name: view.clone().unwrap_or_default(),
                    })
                    .await
                    .map_err(|e| grpc(&e))?
                    .into_inner();
                while let Some(chunk) = stream.message().await.map_err(|e| grpc(&e))? {
                    print!("{}", String::from_utf8_lossy(&chunk.data));
                }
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
                        for n in z["nodes"].as_array().into_iter().flatten().filter(|n| {
                            cli.target_node
                                .as_ref()
                                .is_none_or(|want| n["node"].as_str() == Some(want.as_str()))
                        }) {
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
            SyncCmd::Force { full_snapshot } => {
                if let Some((remote, node)) = ctx.remote_node().await? {
                    remote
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
            if let Some((remote, node)) = ctx.remote_node().await? {
                match cmd {
                    CacheCmd::Stats => {
                        let n = remote.get(&format!("/nodes/{node}"), &[]).await?;
                        let cache = if n["cache"].is_object() {
                            n["cache"].clone()
                        } else {
                            node_summary(&n)
                        };
                        ctx.print(&[], &cache);
                    }
                    CacheCmd::Flush { domain, all: _ } => {
                        remote
                            .post(
                                &format!("/nodes/{node}/cache/flush"),
                                &json!({ "domain": domain }),
                            )
                            .await?;
                        ctx.print(&[], &json!({"node": node, "flush": "requested"}));
                    }
                }
                return Ok(());
            }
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
                FilterCmd::Blocklist(BlocklistCmd::Update { id, all: _ }) => {
                    let path = id.as_ref().map_or_else(
                        || "/filtering/blocklists/refresh".to_string(),
                        |id| format!("/filtering/blocklists/{id}/refresh"),
                    );
                    ctx.require_remote()?.post(&path, &json!({})).await?;
                    ctx.print(
                        &[],
                        &json!({"refresh": "queued", "blocklist": id.as_deref().unwrap_or("all")}),
                    );
                }
                FilterCmd::Rule(RuleCmd::Add {
                    pattern,
                    action,
                    match_type,
                    target,
                    policy,
                }) => {
                    let mut body = json!({
                        "action": format!("{action:?}").to_lowercase(),
                        "match_type": format!("{match_type:?}").to_lowercase(),
                        "pattern": pattern,
                    });
                    if let Some(t) = target {
                        body["target"] = json!(t);
                    }
                    if let Some(p) = policy {
                        body["policy_id"] = json!(p);
                    }
                    let rule = ctx
                        .require_remote()?
                        .post("/filtering/rules", &body)
                        .await?;
                    ctx.print(
                        &["id", "action", "match_type", "pattern"],
                        &Value::Array(vec![rule]),
                    );
                }
                FilterCmd::Stats => {
                    if let Some((remote, node)) = ctx.remote_node().await? {
                        let n = remote.get(&format!("/nodes/{node}"), &[]).await?;
                        ctx.print(
                            &[],
                            &json!({
                                "node": node, "filter_revision": n["filter_revision"],
                                "filter_warnings": n["filter_warnings"],
                                "blocked_percent": n["metrics"]["blocked_percent"],
                            }),
                        );
                        return Ok(());
                    }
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
                NodeCmd::Isolate { node, reason } => {
                    let n = remote
                        .post(
                            &format!("/nodes/{node}/isolate"),
                            &json!({ "reason": reason }),
                        )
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
        Command::Health(HealthCmd::Check { all_nodes }) => {
            if *all_nodes {
                let health = ctx.require_remote()?.get("/health/nodes", &[]).await?;
                let rows = health["data"].as_array().cloned().unwrap_or_default();
                ctx.print(
                    &["node", "status", "max_lag_ms", "pending_zones"],
                    &Value::Array(rows.clone()),
                );
                let unhealthy = rows.iter().filter(|n| !node_healthy(n)).count();
                if unhealthy > 0 {
                    return Err(CliError::new(
                        exit::SYNC,
                        format!("{unhealthy} node(s) not online and synchronized"),
                    ));
                }
            } else {
                let s = ctx
                    .admin()
                    .await?
                    .status(StatusRequest {})
                    .await
                    .map_err(|e| grpc(&e))?
                    .into_inner();
                let checks = local_health(&s);
                let failed = checks.iter().filter(|c| c["ok"] == false).count();
                ctx.print(&["check", "ok", "detail"], &Value::Array(checks));
                if failed > 0 {
                    return Err(CliError::new(
                        exit::SYNC,
                        format!("{failed} health check(s) failed"),
                    ));
                }
            }
        }
        Command::Reload => {
            let r = ctx
                .admin()
                .await?
                .reload(ReloadRequest {})
                .await
                .map_err(|e| grpc(&e))?
                .into_inner();
            if !r.ok {
                return Err(CliError::new(
                    exit::VALIDATION,
                    format!("reload rejected, nothing changed: {}", r.error),
                ));
            }
            ctx.print(
                &[],
                &json!({"applied": r.applied, "restart_required": r.restart_required}),
            );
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

/// `POST /zones` body (docs/08 + docs/16 C16). `master` = native with transfers (Q1).
fn zone_add_body(cmd: &ZoneCmd) -> Result<Value, CliError> {
    let ZoneCmd::Add {
        name,
        kind,
        dnssec,
        view,
        masters,
        forwarders,
        transfer_allow,
        tsig,
        clusters,
        ns,
        email,
    } = cmd
    else {
        return Err(CliError::new(exit::GENERIC, "not a zone add"));
    };
    let invalid = |m: &str| Err(CliError::new(exit::VALIDATION, m.to_string()));
    match kind {
        ZoneType::Master if transfer_allow.is_empty() => {
            return invalid("--type master needs --transfer-allow");
        }
        ZoneType::Slave | ZoneType::Stub if masters.is_empty() => {
            return invalid("--type slave/stub needs --masters");
        }
        ZoneType::Forward if forwarders.is_empty() => {
            return invalid("--type forward needs --forwarders");
        }
        ZoneType::Slave | ZoneType::Forward | ZoneType::Stub if *dnssec => {
            return invalid("--dnssec only applies to native/master zones");
        }
        _ => {}
    }
    let mut body = json!({
        "name": name,
        "type": format!("{kind:?}").to_lowercase(),
    });
    let mut set = |key: &str, value: Value| {
        body[key] = value;
    };
    if *dnssec {
        set("dnssec", json!(true));
    }
    for (key, value) in [
        ("view", view),
        ("tsig_key", tsig),
        ("soa_primary_ns", ns),
        ("soa_admin_email", email),
    ] {
        if let Some(v) = value {
            set(key, json!(v));
        }
    }
    for (key, list) in [
        ("masters", masters),
        ("forwarders", forwarders),
        ("transfer_allow", transfer_allow),
        ("cluster_ids", clusters),
    ] {
        if !list.is_empty() {
            set(key, json!(list));
        }
    }
    Ok(body)
}

/// Key facts of a node resource (`GET /nodes/{node}`).
fn node_summary(n: &Value) -> Value {
    json!({
        "name": n["name"], "status": n["status"], "cluster": n["cluster"]["name"],
        "version": n["version"], "last_heartbeat_at": n["last_heartbeat_at"],
        "zones": format!("{}/{}", n["zones_synced"], n["zones_total"]),
        "qps": n["metrics"]["qps"], "cpu_percent": n["metrics"]["cpu_percent"],
        "rss_bytes": n["metrics"]["rss_bytes"], "config_revision": n["config_revision"],
    })
}

/// A row of `GET /health/nodes` is healthy when online with nothing pending.
fn node_healthy(n: &Value) -> bool {
    n["status"] == "online" && n["pending_zones"].as_u64().unwrap_or(0) == 0
}

/// LMDB fails at 90 % of the map: writes (sync, UPDATE) would soon hit `MDB_MAP_FULL`.
/// The status call itself already read the store, so a reply means it is readable.
fn lmdb_check(s: &magic_dns_proto::v1::StatusResponse) -> Value {
    let (used, map) = (s.lmdb_used_bytes, s.lmdb_map_bytes);
    let mib = |b: u64| b >> 20;
    let (ok, detail) = if map == 0 {
        (
            true,
            format!("{} zone(s); usage not reported by the daemon", s.zones),
        )
    } else {
        (
            used.saturating_mul(10) < map.saturating_mul(9),
            format!(
                "{} zone(s), {} / {} MiB ({}%)",
                s.zones,
                mib(used),
                mib(map),
                used.saturating_mul(100) / map
            ),
        )
    };
    json!({"check": "lmdb", "ok": ok, "detail": detail})
}

/// Local health checks from the daemon status (docs/16 B9).
fn local_health(s: &magic_dns_proto::v1::StatusResponse) -> Vec<Value> {
    let registered = !s.node_id.is_empty();
    let crit: Vec<_> = s.alerts.iter().filter(|a| a.severity == "crit").collect();
    let gateway = s.links.iter().find(|l| l.transport == "grpc");
    let cert = s.alerts.iter().find(|a| a.kind == "tls_cert_expiring");
    let check =
        |name: &str, ok: bool, detail: String| json!({"check": name, "ok": ok, "detail": detail});
    vec![
        check("listeners", !s.listen.is_empty(), s.listen.join(" ")),
        lmdb_check(s),
        check(
            "gateway",
            !registered || gateway.is_some_and(|l| l.state != "error"),
            gateway.map_or_else(
                || "node not registered".to_string(),
                |l| format!("{} {}", l.state, l.detail),
            ),
        ),
        check(
            "nats",
            !registered || s.nats_connected,
            if s.nats_connected {
                "connected"
            } else {
                "disconnected"
            }
            .to_string(),
        ),
        check(
            "certificate",
            cert.is_none_or(|a| a.severity != "crit"),
            cert.map_or_else(|| "ok".to_string(), |a| a.message.clone()),
        ),
        check(
            "alerts",
            crit.is_empty(),
            s.alerts
                .iter()
                .map(|a| format!("[{}] {} {}", a.severity, a.kind, a.subject))
                .collect::<Vec<_>>()
                .join("; "),
        ),
    ]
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
    fn lmdb_check_fails_near_a_full_map() {
        let status = |used, map| magic_dns_proto::v1::StatusResponse {
            lmdb_used_bytes: used,
            lmdb_map_bytes: map,
            ..Default::default()
        };
        assert_eq!(lmdb_check(&status(50 << 20, 256 << 20))["ok"], true);
        assert_eq!(lmdb_check(&status(240 << 20, 256 << 20))["ok"], false);
        assert_eq!(lmdb_check(&status(0, 0))["ok"], true);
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

    fn parse(args: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("magic-dns-cli").chain(args.split_whitespace()))
    }

    #[test]
    fn parses_the_onda_12_forms() {
        let cli = parse("-vv --node ns2 cache flush --all").expect("verbose + node");
        assert_eq!((cli.verbose, cli.target_node.as_deref()), (2, Some("ns2")));
        assert!(matches!(
            parse("health check --all-nodes").map(|c| c.command),
            Ok(Command::Health(HealthCmd::Check { all_nodes: true }))
        ));
        assert!(matches!(
            parse("zone list --view internal").map(|c| c.command),
            Ok(Command::Zone(ZoneCmd::List { view: Some(_) }))
        ));
        assert!(parse("zone dump corp.test --view lan").is_ok());
        assert!(parse("reload").is_ok());
        assert!(parse("filter blocklist update --all").is_ok());
        assert!(parse("filter blocklist update 01ABC").is_ok());
        assert!(parse("filter blocklist update").is_err(), "id or --all");
        assert!(parse("filter rule add --action deny --type regex .*telemetry").is_ok());
        assert!(
            parse("filter rule add --action rewrite --type exact a.test").is_err(),
            "rewrite needs --target"
        );
        assert!(parse("node isolate ns3 --reason kernel").is_ok());
        let add = parse(
            "zone add corp.test --type master --dnssec --transfer-allow 10.0.0.0/8 --clusters a,b",
        )
        .expect("zone add");
        let Command::Zone(cmd) = add.command else {
            panic!("zone command");
        };
        let body = zone_add_body(&cmd).expect("body");
        assert_eq!(body["type"], "master");
        assert_eq!(body["cluster_ids"], json!(["a", "b"]));
        assert_eq!(body["dnssec"], true);
    }

    #[test]
    fn zone_add_validates_per_type() {
        for (args, ok) in [
            ("zone add a.test --type master", false),
            ("zone add a.test --type slave", false),
            ("zone add a.test --type forward --forwarders 9.9.9.9", true),
            (
                "zone add a.test --type stub --masters 192.0.2.1 --dnssec",
                false,
            ),
            ("zone add a.test", true),
        ] {
            let Command::Zone(cmd) = parse(args).expect(args).command else {
                panic!("zone command");
            };
            assert_eq!(zone_add_body(&cmd).is_ok(), ok, "{args}");
        }
    }

    /// Minimal HTTP/1.1 server: records `METHOD path body` and answers with canned JSON.
    async fn fake_api() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16 << 10];
                let mut n = 0;
                let (head_end, length) = loop {
                    let Ok(read) = stream.read(&mut buf[n..]).await else {
                        return;
                    };
                    n += read;
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        break (end + 4, length);
                    }
                };
                while n < head_end + length {
                    let Ok(read) = stream.read(&mut buf[n..]).await else {
                        return;
                    };
                    n += read;
                }
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut first = text.split_whitespace();
                let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
                log.lock()
                    .expect("log")
                    .push(format!("{method} {path} {}", &text[head_end..]));
                let body = if path.starts_with("/api/v1/health/nodes") {
                    r#"{"data":[{"node":"ns1","status":"online","pending_zones":0},{"node":"ns2","status":"offline","pending_zones":3}]}"#
                } else {
                    r#"{"data":{"id":"01","name":"ns3","status":"isolated"}}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (url, seen)
    }

    #[tokio::test]
    async fn remote_commands_hit_the_documented_routes() {
        let (url, seen) = fake_api().await;
        let run_args =
            |args: &str| parse(&format!("--quiet --remote {url} --token t {args}")).expect(args);
        for args in [
            "node isolate ns3 --reason kernel",
            "--node ns3 cache flush --domain ads.test",
            "filter blocklist update --all",
            "filter blocklist update 01L",
            "filter rule add --action deny --type exact ads.test --policy 01P",
            "zone add corp.test --type forward --forwarders 9.9.9.9",
        ] {
            run(&run_args(args)).await.expect(args);
        }
        let health = run(&run_args("health check --all-nodes")).await;
        assert_eq!(health.map_err(|e| e.code).err(), Some(exit::SYNC));
        let seen = seen.lock().expect("log").clone();
        let expect = [
            ("POST /api/v1/nodes/ns3/isolate", r#""reason":"kernel""#),
            (
                "POST /api/v1/nodes/ns3/cache/flush",
                r#""domain":"ads.test""#,
            ),
            ("POST /api/v1/filtering/blocklists/refresh", ""),
            ("POST /api/v1/filtering/blocklists/01L/refresh", ""),
            ("POST /api/v1/filtering/rules", r#""match_type":"exact""#),
            ("POST /api/v1/zones", r#""forwarders":["9.9.9.9"]"#),
            ("GET /api/v1/health/nodes", ""),
        ];
        assert_eq!(seen.len(), expect.len(), "{seen:#?}");
        for (line, (route, body)) in seen.iter().zip(expect) {
            assert!(line.starts_with(route), "{line} vs {route}");
            assert!(line.contains(body), "{line} lacks {body}");
        }
    }
}
