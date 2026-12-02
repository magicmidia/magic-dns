//! Local administration API (`AdminService`) for magic-dns-cli and magic-dns-tui (docs/04 §2–3).
//! Served on a Unix socket (0660) or a loopback TCP port; works without network or Control Plane.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, Record, RecordType};
use hickory_proto::serialize::binary::BinEncodable as _;
use magic_dns_core::encode;
use magic_dns_core::resolve::{Outcome, Transport, Upstream, answer_with, upstream};
use magic_dns_core::store::Store;
use magic_dns_proto::v1::admin_service_server::{AdminService, AdminServiceServer};
use magic_dns_proto::v1::{
    CacheFlushRequest, CacheFlushResponse, DiagStep, DiagTraceRequest, DiagTraceResponse,
    ForceSyncRequest, ForceSyncResponse, ListRecordsRequest, ListRecordsResponse, ListZonesRequest,
    ListZonesResponse, LocalRecord, StatusRequest, StatusResponse, StreamStatsRequest, ZoneSummary,
};
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::config::AdminConfig;
use crate::filter::Filters;
use crate::stats::STATS;
use crate::sync::Node;
use magic_dns_filter::{Action, Source};
use magic_dns_proto::v1::{
    FilterBlocklist, FilterStatsRequest, FilterStatsResponse, FilterTestRequest,
    FilterTestResponse, QueryLog, StreamQueryLogsRequest,
};
use std::sync::atomic::Ordering::Relaxed;

#[derive(Debug, Clone)]
pub struct Admin {
    pub store: Arc<Store>,
    pub resolver: Option<Arc<magic_dns_resolver::Resolver>>,
    pub filters: Arc<Filters>,
    pub telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    pub node: Option<Arc<Node>>,
    pub listen: Vec<SocketAddr>,
    pub started: Instant,
    /// Split-horizon views: the diag trace answers from the client's view, like the hot path.
    pub views: Arc<crate::views::Views>,
}

/// Flushes the answer cache: everything (`domain` empty) or `domain` and every name below it.
///
/// # Errors
/// `domain` is not a valid DNS name.
pub fn flush_cache(resolver: &magic_dns_resolver::Resolver, domain: &str) -> Result<u64, String> {
    let domain = domain.trim();
    if domain.is_empty() {
        return Ok(resolver.cache().flush(None));
    }
    let mut name = Name::from_ascii(domain)
        .map_err(|e| e.to_string())?
        .to_lowercase();
    name.set_fqdn(true);
    let wire = name.to_bytes().map_err(|e| e.to_string())?;
    Ok(resolver.cache().flush(Some(&wire)))
}

fn storage_error(e: impl std::fmt::Display) -> Status {
    Status::internal(format!("local storage: {e}"))
}

impl Admin {
    async fn status(&self) -> Result<StatusResponse, Status> {
        let zones = self.store.zone_serials().map_err(storage_error)?.len();
        let (node_id, nats, last_sync) = match &self.node {
            Some(n) => (
                n.identity.read().await.node_id.clone(),
                n.nats_connected(),
                n.last_sync(),
            ),
            None => (String::new(), false, 0),
        };
        Ok(StatusResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_seconds: self.started.elapsed().as_secs(),
            node_id,
            zones: u32::try_from(zones).unwrap_or(u32::MAX),
            nats_connected: nats,
            last_sync_unix: last_sync,
            counters: Some({
                let mut c = STATS.snapshot();
                c.blocked = self.filters.blocked.load(Relaxed);
                c.rewritten = self.filters.rewritten.load(Relaxed);
                c.telemetry_dropped = self
                    .telemetry
                    .as_ref()
                    .map_or(0, |t| t.dropped_total.load(Relaxed));
                c
            }),
            listen: self.listen.iter().map(ToString::to_string).collect(),
            cache_entries: self.resolver.as_ref().map_or(0, |r| r.cache().len()),
            recursion_enabled: self.resolver.is_some(),
            config_source: "toml".into(),
            ..StatusResponse::default()
        })
    }
}

impl Admin {
    /// Runs the loaded filter engine for (domain, client) — same decision as the hot path.
    fn filter_test(&self, domain: &str, client: &str) -> Result<FilterTestResponse, Status> {
        let wire = magic_dns_filter::name::to_wire(domain.trim())
            .ok_or_else(|| Status::invalid_argument("domain"))?;
        let ip: std::net::IpAddr = if client.trim().is_empty() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            client
                .trim()
                .parse()
                .map_err(|_| Status::invalid_argument("client must be an IP address"))?
        };
        let engine = self.filters.engine();
        let verdict = engine.check(
            &wire,
            &self.filters.client(ip, engine.needs_mac(), None),
            crate::filter::now_week_minute(),
        );
        let (action, block_mode) = match verdict.action {
            Action::Pass => ("pass", String::new()),
            Action::Block(mode) => ("block", mode.as_str().to_string()),
            Action::Rewrite(_) => ("rewrite", String::new()),
        };
        let (source_kind, detail) = match verdict.source {
            Source::None => ("none", String::new()),
            Source::Rule { allow, pattern } => (
                "rule",
                format!("{} {pattern}", if allow { "allow" } else { "deny" }),
            ),
            Source::Blocklist { id, exception } => (
                "blocklist",
                if exception {
                    format!("{id} (exceção @@)")
                } else {
                    id.to_string()
                },
            ),
            Source::Rewrite { domain, target } => ("rewrite", format!("{domain} → {target}")),
        };
        let (policy_id, policy_name) = verdict
            .policy
            .map(|(id, name)| (id.to_string(), name.to_string()))
            .unwrap_or_default();
        Ok(FilterTestResponse {
            action: action.into(),
            policy_id,
            policy_name,
            source_kind: source_kind.into(),
            detail,
            block_mode,
            revision: engine.revision(),
        })
    }
}

impl Admin {
    /// Trace of a Safe Search rewrite: the same CNAME + target answer the hot path sends.
    async fn trace_rewrite(
        &self,
        resolver: &Arc<magic_dns_resolver::Resolver>,
        req: &DiagTraceRequest,
        query: &[u8],
        filter_step: DiagStep,
    ) -> Result<Response<DiagTraceResponse>, Status> {
        let ip = req
            .client
            .trim()
            .parse()
            .unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
        let wire = magic_dns_filter::name::to_wire(req.qname.trim())
            .ok_or_else(|| Status::invalid_argument("qname"))?;
        let target: Box<[u8]> = {
            let engine = self.filters.engine();
            let verdict = engine.check(
                &wire,
                &self.filters.client(ip, engine.needs_mac(), None),
                crate::filter::now_week_minute(),
            );
            match verdict.action {
                Action::Rewrite(target) => target.into(),
                _ => return Err(Status::aborted("filter changed during the trace; retry")),
            }
        };
        let started = Instant::now();
        let bytes = resolver
            .resolve_rewrite(query, Transport::Tcp, &target, crate::server::FILTER_TTL)
            .await
            .ok_or_else(|| Status::internal("query dropped"))?;
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let response = Message::from_vec(&bytes).map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(DiagTraceResponse {
            steps: vec![
                filter_step,
                DiagStep {
                    stage: "recursion".into(),
                    outcome: "rewrite target resolved".into(),
                },
            ],
            rcode: response.metadata.response_code.to_string(),
            authoritative: false,
            answers: response.answers.iter().map(local_record).collect(),
            authority: Vec::new(),
            latency_us,
        }))
    }
}

fn describe_filter(f: &FilterTestResponse) -> String {
    let mut text = match f.action.as_str() {
        "block" => format!("blocked ({})", f.block_mode),
        "rewrite" => "rewritten (Safe Search)".to_string(),
        _ => "pass".to_string(),
    };
    if !f.detail.is_empty() {
        text = format!("{text} — {} {}", f.source_kind, f.detail);
    }
    if !f.policy_name.is_empty() {
        text = format!("{text} [policy {}]", f.policy_name);
    }
    if f.revision == 0 {
        text.push_str(" (no filter bundle yet)");
    }
    text
}

fn local_record(r: &Record) -> LocalRecord {
    LocalRecord {
        name: r.name.to_ascii(),
        r#type: r.record_type().to_string(),
        ttl: r.ttl,
        content: r.data.to_string(),
    }
}

#[tonic::async_trait]
#[allow(clippy::too_many_lines)] // diag_trace walks the whole pipeline in one place
impl AdminService for Admin {
    async fn status(&self, _: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        Ok(Response::new(Admin::status(self).await?))
    }

    async fn list_zones(
        &self,
        _: Request<ListZonesRequest>,
    ) -> Result<Response<ListZonesResponse>, Status> {
        let zones = self
            .store
            .list_zones()
            .map_err(storage_error)?
            .into_iter()
            .map(|z| ZoneSummary {
                zone_id: z.zone_id,
                name: z.name,
                serial: u64::from(z.serial),
                rrsets: u32::try_from(z.rrsets).unwrap_or(u32::MAX),
                view: u32::from(z.view),
                ..ZoneSummary::default()
            })
            .collect();
        Ok(Response::new(ListZonesResponse { zones }))
    }

    async fn list_records(
        &self,
        request: Request<ListRecordsRequest>,
    ) -> Result<Response<ListRecordsResponse>, Status> {
        let req = request.into_inner();
        let zone = if req.zone.ends_with('.') {
            req.zone.to_ascii_lowercase()
        } else {
            format!("{}.", req.zone.to_ascii_lowercase())
        };
        let view = u16::try_from(req.view).map_err(|_| Status::invalid_argument("view"))?;
        let sets = self
            .store
            .zone_rrsets_in(view, &zone)
            .map_err(storage_error)?
            .ok_or_else(|| {
                Status::not_found(format!("zone {zone} (view {view}) is not on this node"))
            })?;
        let wanted = req.r#type.to_ascii_uppercase();
        let records = sets
            .into_iter()
            .filter(|(_, t, _)| wanted.is_empty() || encode::type_name(*t) == wanted)
            .flat_map(|(owner, t, set)| {
                set.rdatas.into_iter().map(move |rdata| LocalRecord {
                    name: owner.clone(),
                    r#type: encode::type_name(t),
                    ttl: set.ttl,
                    content: encode::rdata_to_text(t, &rdata),
                })
            })
            .collect();
        Ok(Response::new(ListRecordsResponse { records }))
    }

    async fn force_sync(
        &self,
        request: Request<ForceSyncRequest>,
    ) -> Result<Response<ForceSyncResponse>, Status> {
        let accepted = self.node.as_ref().is_some_and(|n| {
            n.request_sync(request.get_ref().full_snapshot);
            true
        });
        Ok(Response::new(ForceSyncResponse { accepted }))
    }

    async fn cache_flush(
        &self,
        request: Request<CacheFlushRequest>,
    ) -> Result<Response<CacheFlushResponse>, Status> {
        let Some(resolver) = &self.resolver else {
            return Ok(Response::new(CacheFlushResponse { entries_removed: 0 }));
        };
        let entries_removed = flush_cache(resolver, &request.into_inner().domain)
            .map_err(|e| Status::invalid_argument(format!("domain: {e}")))?;
        Ok(Response::new(CacheFlushResponse { entries_removed }))
    }

    async fn diag_trace(
        &self,
        request: Request<DiagTraceRequest>,
    ) -> Result<Response<DiagTraceResponse>, Status> {
        let req = request.into_inner();
        let name = Name::from_ascii(&req.qname)
            .map_err(|e| Status::invalid_argument(format!("qname: {e}")))?;
        let qtype: RecordType = req
            .qtype
            .to_ascii_uppercase()
            .parse()
            .map_err(|_| Status::invalid_argument("qtype"))?;
        let mut query = Message::new(0x4D44, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, qtype));
        let bytes = query
            .to_vec()
            .map_err(|e| Status::internal(e.to_string()))?;

        let filter = self.filter_test(&req.qname, &req.client)?;
        let filter_step = DiagStep {
            stage: "filter".into(),
            outcome: describe_filter(&filter),
        };
        if filter.action == "block" {
            // The pipeline stops here, exactly like the hot path.
            let rcode = match filter.block_mode.as_str() {
                "nxdomain" => "NXDOMAIN",
                "refused" => "REFUSED",
                _ => "NOERROR",
            };
            return Ok(Response::new(DiagTraceResponse {
                steps: vec![filter_step],
                rcode: rcode.into(),
                authoritative: false,
                answers: Vec::new(),
                authority: Vec::new(),
                latency_us: 0,
            }));
        }

        if filter.action == "rewrite" {
            if let Some(resolver) = &self.resolver {
                return self
                    .trace_rewrite(resolver, &req, &bytes, filter_step)
                    .await;
            }
        }

        let mut buf = vec![0u8; usize::from(u16::MAX)];
        buf[..bytes.len()].copy_from_slice(&bytes);
        let started = Instant::now();
        // Same view as a query from that client (default for local traces).
        let view = req
            .client
            .trim()
            .parse()
            .map_or(magic_dns_core::store::DEFAULT_VIEW, |ip| {
                self.views.select(ip)
            });
        // The trace runs as a trusted local client: recursion is allowed whenever it is enabled.
        let (len, cache, recursion) = match answer_with(
            &self.store,
            view,
            &mut buf,
            bytes.len(),
            Transport::Tcp,
            self.resolver.is_some(),
        ) {
            Outcome::Respond(n) => (
                n,
                "not used (local zone)".to_string(),
                "not needed".to_string(),
            ),
            Outcome::Drop => return Err(Status::internal("query dropped")),
            Outcome::Upstream(route) => {
                let resolver = self
                    .resolver
                    .as_ref()
                    .ok_or_else(|| Status::internal("recursion disabled"))?;
                if matches!(route, magic_dns_core::resolve::Route::Alias { .. }) {
                    return Err(Status::failed_precondition(
                        "ALIAS owner: flattened by the node resolver at query time (docs/14 §3)",
                    ));
                }
                let upstream = upstream(&self.store, &bytes, route)
                    .ok_or_else(|| Status::internal("zone vanished during the trace"))?;
                let route = match &upstream {
                    Upstream::Forward(t) => format!("forward zone → {}", t.join(", ")),
                    Upstream::Stub { servers, .. } => {
                        format!("stub zone → {}", servers.join(", "))
                    }
                    Upstream::Recursion => "recursive resolution".to_string(),
                };
                if let Some(n) =
                    resolver.answer_from_cache(&mut buf, bytes.len(), Transport::Tcp, |_| {
                        Some(upstream.clone())
                    })
                {
                    (n, "hit".to_string(), format!("{route} (not needed)"))
                } else {
                    let response = resolver
                        .resolve(&bytes, Transport::Tcp, &upstream)
                        .await
                        .ok_or_else(|| Status::internal("query dropped"))?;
                    buf[..response.len()].copy_from_slice(&response);
                    (response.len(), "miss".to_string(), route)
                }
            }
        };
        let latency_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let response =
            Message::from_vec(&buf[..len]).map_err(|e| Status::internal(e.to_string()))?;

        let rcode = response.metadata.response_code;
        let authoritative = response.metadata.authoritative;
        let auth_outcome = if authoritative {
            format!("authoritative answer ({rcode}, view {view})")
        } else if cache != "not used (local zone)" {
            "no local zone".to_string()
        } else if rcode == hickory_proto::op::ResponseCode::Refused {
            "no local zone (recursion disabled)".to_string()
        } else {
            "delegation (referral)".to_string()
        };
        let steps = vec![
            DiagStep {
                stage: "acl".into(),
                outcome: "not configured yet (Onda 8)".into(),
            },
            filter_step,
            DiagStep {
                stage: "authoritative".into(),
                outcome: auth_outcome,
            },
            DiagStep {
                stage: "cache".into(),
                outcome: cache,
            },
            DiagStep {
                stage: "recursion".into(),
                outcome: recursion,
            },
        ];
        Ok(Response::new(DiagTraceResponse {
            steps,
            rcode: rcode.to_string(),
            authoritative,
            answers: response.answers.iter().map(local_record).collect(),
            authority: response.authorities.iter().map(local_record).collect(),
            latency_us,
        }))
    }

    async fn filter_test(
        &self,
        request: Request<FilterTestRequest>,
    ) -> Result<Response<FilterTestResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(Admin::filter_test(
            self,
            &req.domain,
            &req.client,
        )?))
    }

    async fn filter_stats(
        &self,
        _: Request<FilterStatsRequest>,
    ) -> Result<Response<FilterStatsResponse>, Status> {
        let engine = self.filters.engine();
        Ok(Response::new(FilterStatsResponse {
            revision: engine.revision(),
            policies: u32::try_from(engine.policies()).unwrap_or(u32::MAX),
            blocklists: crate::filter::stored_lists(&self.store)
                .into_iter()
                .map(|(id, entries, sha256)| FilterBlocklist {
                    id,
                    entries,
                    sha256,
                })
                .collect(),
            blocked: self.filters.blocked.load(Relaxed),
            rewritten: self.filters.rewritten.load(Relaxed),
            warnings: engine.warnings().to_vec(),
        }))
    }

    type StreamQueryLogsStream = Pin<Box<dyn Stream<Item = Result<QueryLog, Status>> + Send>>;

    async fn stream_query_logs(
        &self,
        request: Request<StreamQueryLogsRequest>,
    ) -> Result<Response<Self::StreamQueryLogsStream>, Status> {
        let req = request.into_inner();
        let telemetry = self.telemetry.as_ref().ok_or_else(|| {
            Status::failed_precondition("telemetry disabled ([telemetry] enabled = false)")
        })?;
        let cidr = match req.client_cidr.trim() {
            "" => None,
            c => Some(
                crate::acl::Cidr::parse(c).map_err(|e| Status::invalid_argument(e.to_string()))?,
            ),
        };
        let rcode = req.rcode.trim().to_ascii_uppercase();
        let mut rx = telemetry.subscribe();
        let (tx, out) = tokio::sync::mpsc::channel(256);
        tokio::spawn(async move {
            loop {
                // Also wake up when the client goes away, even if no event matches its filter:
                // otherwise the task (and its receiver, which keeps the tail fan-out busy) lives forever.
                let received = tokio::select! {
                    received = rx.recv() => received,
                    () = tx.closed() => break,
                };
                let log = match received {
                    Ok(log) => log,
                    // A slow client skips events instead of slowing the node down.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                let ip = match log.client_ip.len() {
                    4 => <[u8; 4]>::try_from(log.client_ip.as_slice())
                        .ok()
                        .map(std::net::IpAddr::from),
                    16 => <[u8; 16]>::try_from(log.client_ip.as_slice())
                        .ok()
                        .map(std::net::IpAddr::from),
                    _ => None,
                };
                let keep = (rcode.is_empty() || log.rcode == rcode)
                    && (!req.blocked_only || log.source == "blocked")
                    && cidr.is_none_or(|c| ip.is_some_and(|ip| c.contains(ip)));
                if keep && tx.send(Ok((*log).clone())).await.is_err() {
                    break; // client went away
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out),
        )))
    }

    type StreamStatsStream = Pin<Box<dyn Stream<Item = Result<StatusResponse, Status>> + Send>>;

    async fn stream_stats(
        &self,
        request: Request<StreamStatsRequest>,
    ) -> Result<Response<Self::StreamStatsStream>, Status> {
        let interval = Duration::from_millis(match request.get_ref().interval_ms {
            0 => 250,
            ms => u64::from(ms.clamp(100, 10_000)),
        });
        let admin = self.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                if tx.send(admin.status().await).await.is_err() {
                    break; // client went away
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    async fn reload(
        &self,
        _: Request<magic_dns_proto::v1::ReloadRequest>,
    ) -> Result<Response<magic_dns_proto::v1::ReloadResponse>, Status> {
        Err(Status::unimplemented("reload: Onda 12 (B7)"))
    }

    type ZoneDumpStream =
        Pin<Box<dyn Stream<Item = Result<magic_dns_proto::v1::ZoneDumpChunk, Status>> + Send>>;

    async fn zone_dump(
        &self,
        _: Request<magic_dns_proto::v1::ZoneDumpRequest>,
    ) -> Result<Response<Self::ZoneDumpStream>, Status> {
        Err(Status::unimplemented("zone dump: Onda 12 (B7)"))
    }
}

/// Serves the admin API on the configured endpoints until the process exits.
///
/// # Errors
/// Bind failures.
pub async fn serve(cfg: &AdminConfig, admin: Admin) -> anyhow::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(addr) = cfg.listen {
        anyhow::ensure!(
            addr.ip().is_loopback(),
            "admin.listen must be a loopback address (no authentication)"
        );
        let svc = AdminServiceServer::new(admin.clone());
        tracing::info!(%addr, "admin api listening (tcp loopback)");
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve(addr)
                .await
                .map_err(anyhow::Error::from)
        });
    }
    #[cfg(unix)]
    if let Some(path) = cfg.socket.clone() {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            std::fs::remove_file(&path)?; // stale socket from a previous run
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let listener = tokio::net::UnixListener::bind(&path)?;
        // Access control is the file mode + the magic-dns group (systemd RuntimeDirectory).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
        tracing::info!(path = %path.display(), "admin api listening (unix socket)");
        let svc = AdminServiceServer::new(admin);
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
                .await
                .map_err(anyhow::Error::from)
        });
    }
    #[cfg(not(unix))]
    let _ = admin;
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}
