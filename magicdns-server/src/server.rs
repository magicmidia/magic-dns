//! UDP and TCP listeners. shortcut: one task per socket on the default tokio runtime;
//! `SO_REUSEPORT` shared-nothing workers, `recvmmsg` and `io_uring` arrive in Onda 11 (ADR-006).
//!
//! Fast path (in place, no allocation): authoritative answer or recursive cache hit.
//! Slow path: a cache miss is resolved in its own task (UDP) or awaited inline (TCP).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use magic_dns_core::resolve::{
    Outcome, Route, Transport, Upstream, alias_local, alias_target, answer_in, upstream,
};
use magic_dns_core::store::Store;
use magic_dns_core::wire;
use magic_dns_resolver::Resolver;

use crate::edns::{self, ClientSlot, Request};
use crate::filter::Filters;
use crate::stats::STATS;
use crate::telemetry::{Event, Protocol, Source as TraceSource, Telemetry, Trace};
use crate::tuning::{self, LogLevel, Tuned};
use magic_dns_core::wire::{Owner, Section};
use magic_dns_filter::{Action, BlockMode, LogMode, Source};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::time::{Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

pub const UDP_BUF: usize = 4096;
/// RFC 7766 §6.2.3: idle connections are closed; every read/write is bounded too.
#[allow(clippy::cast_lossless)] // `u64::from` is not const
const TCP_IDLE: Duration = Duration::from_secs(edns::TCP_IDLE_SECS as u64);
const TCP_IO: Duration = Duration::from_secs(5);
/// Open TCP/`DoT`/`DoH` connections, capped by `[hardening] max_tcp_connections` (each holds a
/// 64 KiB buffer: a flood must not exhaust memory).
static TCP_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// One open stream connection.
struct TcpSlot;

impl TcpSlot {
    /// `None` = over the cap (the connection is closed at once).
    fn acquire() -> Option<Self> {
        let max = tuning::get().1.max_tcp_connections;
        if TCP_CONNECTIONS.fetch_add(1, Relaxed) >= max {
            TCP_CONNECTIONS.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Self)
    }
}

impl Drop for TcpSlot {
    fn drop(&mut self) {
        TCP_CONNECTIONS.fetch_sub(1, Relaxed);
    }
}

/// Everything a listener needs to answer a query.
#[derive(Debug)]
pub struct Engine {
    pub store: Arc<Store>,
    pub resolver: Option<Arc<Resolver>>,
    pub inflight: Arc<Semaphore>,
    pub filters: Arc<Filters>,
    /// Query logs (docs/11); `None` when `[telemetry] enabled = false`.
    pub telemetry: Option<Arc<Telemetry>>,
    /// `DNSTap` output (docs/11 §8), opt-in.
    pub dnstap: Option<Arc<crate::dnstap::Tap>>,
    /// Zone transfers / NOTIFY (docs/12 §4).
    pub transfers: Arc<crate::xfr::Transfers>,
    /// UDP response rate limiting (docs/12 §6).
    pub rrl: Option<Arc<crate::rrl::Rrl>>,
    /// Split-horizon views (docs/14 §1).
    pub views: Arc<crate::views::Views>,
    /// Concurrent ALIAS lookups (any client may trigger them; kept apart from inflight).
    pub alias_inflight: Arc<Semaphore>,
}

/// Slow-path work, run off the receive loop.
enum Job {
    Upstream(Upstream),
    /// Filter rewrite (Safe Search): CNAME to this target (wire form) plus its records.
    Rewrite(Box<[u8]>),
    /// ALIAS flattening (docs/14 §3): A/AAAA of its target under the question's name.
    Alias(Box<magic_dns_core::resolve::Alias>),
    /// Forward/stub zone of a non-default view: resolved outside the shared cache.
    Private(Upstream),
    /// RFC 2136 UPDATE verified here, forwarded to the Control Plane (docs/16 A3).
    Update(Box<crate::update::Prepared>),
}

enum Step {
    /// Response length written in `buf` (`None` = drop).
    Done(Option<usize>),
    Resolve(Job, OwnedSemaphorePermit),
}

/// TTL of filtered answers (docs/10 §1.4): short, so unblocking takes effect quickly.
pub const FILTER_TTL: u32 = 10;

impl Engine {
    // Per-query context, passed by value on the hot path; one linear dispatch (ACL, opcodes, EDNS,
    // local answer, ALIAS, upstream) that splitting would only spread over more borrows.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle(
        &self,
        buf: &mut [u8],
        len: usize,
        protocol: Protocol,
        peer: SocketAddr,
        client_id: Option<&str>,
        trace: &mut Trace,
        (req, tuned): (&Request, &Tuned),
    ) -> Step {
        let transport = if protocol == Protocol::Udp {
            Transport::Udp
        } else {
            Transport::Tcp
        };
        let ip = peer.ip();
        if tuned.refuses(ip) {
            trace.local_ede = Some(magic_dns_resolver::EDE_PROHIBITED);
            return Step::Done(refused(buf, len));
        }
        // NOTIFY (opcode 4) from a master of one of our secondary zones.
        if len > 3 && (buf[2] >> 3) & 0x0F == 4 && buf[2] & 0x80 == 0 {
            let (view, inherit) = self.views.pick(ip);
            return Step::Done(self.transfers.on_notify(buf, len, peer, view, inherit));
        }
        // RFC 2136 UPDATE (opcode 5): checked here, forwarded off the receive loop.
        if len > 3 && (buf[2] >> 3) & 0x0F == 5 && buf[2] & 0x80 == 0 {
            let (view, inherit) = self.views.pick(ip);
            let stream = matches!(protocol, Protocol::Udp | Protocol::Tcp | Protocol::Dot);
            return match crate::update::check(&self.store, buf, len, stream, peer, view, inherit) {
                crate::update::Checked::Answer(out) => Step::Done(out),
                crate::update::Checked::Forward(update) => self.slow(Job::Update(update), buf, len),
            };
        }
        // IXFR over UDP (RFC 1995 §2): incremental if it fits, else the SOA (the client goes to TCP).
        if protocol == Protocol::Udp && crate::xfr::transfer_qtype(&buf[..len]) == Some(251) {
            let (view, inherit) = self.views.pick(ip);
            return Step::Done(self.transfers.ixfr_udp(buf, len, peer, view, inherit));
        }
        if let Some(n) = edns::precheck(req, tuned, buf, len, ip, protocol == Protocol::Udp) {
            return Step::Done(Some(n));
        }
        // RPZ export (docs/16 A12): its secondaries ask the SOA (BIND) or NS before transferring.
        if matches!(req.qtype, 2 | 6) {
            if let Some(n) = crate::rpz::answer(buf, len, peer) {
                return Step::Done(Some(n));
            }
        }
        let recursion = self.resolver.is_some() && tuned.recursion_allow.contains(ip);
        // CH TXT version.bind & co. and DDR `_dns.resolver.arpa` SVCB (docs/16 A13/A15).
        if req.qclass == 3 || req.qtype == 64 {
            if let Some(n) = edns::synthesize(tuned, buf, len, recursion) {
                return Step::Done(Some(n));
            }
        }
        if let Some(step) = self.filter(buf, len, transport, peer, client_id, recursion, trace) {
            return step;
        }
        let (view, inherit) = self.views.pick(ip);
        // Catalog zones (RFC 9432 §7): only their transfer peers may query them.
        let catalog_denied = std::cell::Cell::new(false);
        let catalog_peer = |h: &magic_dns_core::store::ArchivedZoneHeader| {
            let allowed = h
                .xfr_allow
                .iter()
                .filter_map(|c| crate::acl::Cidr::parse(c.as_str()).ok())
                .any(|c| c.contains(ip));
            catalog_denied.set(!allowed);
            allowed
        };
        match answer_in(
            &self.store,
            view,
            inherit,
            buf,
            len,
            transport,
            recursion,
            tuned.minimal_responses,
            &catalog_peer,
        ) {
            Outcome::Respond(n) => {
                // REFUSED by policy (catalog zone, class CH hidden) or for a name we do not serve.
                if buf.get(3).is_some_and(|b| b & 0x0F == wire::rcode::REFUSED) {
                    trace.local_ede = Some(if catalog_denied.get() || req.qclass != 1 {
                        magic_dns_resolver::EDE_PROHIBITED
                    } else {
                        magic_dns_resolver::EDE_NOT_AUTHORITATIVE
                    });
                }
                Step::Done(Some(n))
            }
            Outcome::Drop => Step::Done(None),
            // Authoritative feature: every client gets it, recursion ACL or not (needs a resolver).
            Outcome::Upstream(route @ Route::Alias { .. }) => {
                let Some(alias) = alias_target(&self.store, &buf[..len], route) else {
                    return Step::Done(servfail(buf, len));
                };
                // Target in a local zone: straight from LMDB (no upstream, no loop through ourselves).
                if let Some(n) =
                    alias_local(&self.store, view, inherit, buf, len, transport, &alias)
                {
                    return Step::Done(Some(n));
                }
                if self.resolver.is_none() {
                    return Step::Done(servfail(buf, len));
                }
                trace.source = TraceSource::Upstream;
                // Any client can trigger these: its own small budget, so ALIAS floods never starve recursion.
                match Arc::clone(&self.alias_inflight).try_acquire_owned() {
                    Ok(permit) => Step::Resolve(Job::Alias(Box::new(alias)), permit),
                    Err(_) => Step::Done(servfail(buf, len)),
                }
            }
            Outcome::Upstream(route) => {
                let Some(resolver) = &self.resolver else {
                    return Step::Done(None);
                };
                let store = &self.store;
                // Forward/stub zones of a non-default view are private to it: no shared cache (docs/14 §1).
                let private = matches!(route, Route::Zone { view, .. } if view != magic_dns_core::store::DEFAULT_VIEW);
                if private {
                    trace.source = TraceSource::Upstream;
                    let Some(upstream) = upstream(store, &buf[..len], route) else {
                        return Step::Done(servfail(buf, len));
                    };
                    return self.slow(Job::Private(upstream), buf, len);
                }
                if let Some(n) =
                    resolver.answer_from_cache(buf, len, transport, |q| upstream(store, q, route))
                {
                    STATS.cache_hit();
                    trace.source = TraceSource::Cache;
                    return Step::Done(Some(n));
                }
                STATS.cache_miss();
                trace.source = TraceSource::Upstream;
                let Some(upstream) = upstream(store, &buf[..len], route) else {
                    return Step::Done(servfail(buf, len));
                };
                self.slow(Job::Upstream(upstream), buf, len)
            }
        }
    }

    /// Queues one query log event (after the response is written; never blocks). `[telemetry]
    /// query_log_level` and `sample_percent` filter before the queue (docs/16 A9).
    #[allow(clippy::too_many_arguments)] // per-query context, passed by value on the hot path
    fn log(
        &self,
        at: SystemTime,
        started: Instant,
        peer: SocketAddr,
        protocol: Protocol,
        response: &[u8],
        mut trace: Trace,
        tuned: &Tuned,
    ) {
        crate::stats::record_latency(
            u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX),
        );
        // `logging.anonymize_ip`: no full client address leaves the node (query log and dnstap).
        if tuned.anonymize_ip && trace.log == LogMode::Full {
            trace.log = LogMode::Truncate;
        }
        if let Some(tap) = &self.dnstap {
            tap.record(peer, protocol, at, response, trace.log);
        }
        let Some(telemetry) = &self.telemetry else {
            return;
        };
        let wanted = match tuned.log_level {
            LogLevel::All => true,
            LogLevel::Off => false,
            LogLevel::ErrorsAndBlocks => {
                response.get(3).is_some_and(|b| b & 0x0F != 0)
                    || trace.log_only
                    || matches!(trace.source, TraceSource::Blocked | TraceSource::Rewrite)
            }
        };
        if !wanted || !sampled(tuned.sample_percent) || monitoring(tuned, response) {
            return;
        }
        if let Some(mut event) = Event::new(at, started, peer, protocol, response, trace) {
            if telemetry.answers {
                event.attach(response);
            }
            telemetry.record(event);
        }
    }

    fn slow(&self, job: Job, buf: &mut [u8], len: usize) -> Step {
        match Arc::clone(&self.inflight).try_acquire_owned() {
            Ok(permit) => Step::Resolve(job, permit),
            // Overloaded: fail fast instead of queueing unbounded work.
            Err(_) => Step::Done(servfail(buf, len)),
        }
    }

    /// Filtering (docs/10 §1), before the cache and the local zones. `None` = the query goes on.
    #[allow(clippy::too_many_arguments)] // per-query context, passed by value on the hot path
    fn filter(
        &self,
        buf: &mut [u8],
        len: usize,
        transport: Transport,
        peer: SocketAddr,
        client_id: Option<&str>,
        recursion: bool,
        trace: &mut Trace,
    ) -> Option<Step> {
        let engine = self.filters.engine();
        if !engine.is_active() {
            return None;
        }
        let query = wire::parse_query(&buf[..len]).ok()?;
        let client = self
            .filters
            .client(peer.ip(), engine.needs_mac(), client_id);
        let verdict = engine.check(query.qname, &client, crate::filter::now_week_minute());
        trace.log = verdict.log;
        trace.log_only = verdict.log_only;
        // Blocklists are Filtered (17), the operator's own rules Blocked (15) (RFC 8914).
        let ede = if matches!(verdict.source, Source::Blocklist { .. }) {
            magic_dns_resolver::EDE_FILTERED
        } else {
            magic_dns_resolver::EDE_BLOCKED
        };
        match verdict.source {
            Source::Rule { pattern, .. } => trace.set_rule(format_args!("rule:{pattern}")),
            Source::Blocklist { id, .. } => trace.set_rule(format_args!("list:{id}")),
            Source::Rewrite { target, .. } => trace.set_rule(format_args!("rewrite:{target}")),
            Source::None => {}
        }
        let (meta, qtype) = (query.meta(), query.qtype);
        let limit = response_limit(&meta, transport);
        match verdict.action {
            Action::Pass => None,
            Action::Block(mode) => {
                self.filters.blocked.fetch_add(1, Relaxed);
                trace.source = TraceSource::Blocked;
                trace.local_ede = Some(ede);
                Some(Step::Done(Some(block_response(
                    buf, &meta, qtype, mode, limit, recursion,
                ))))
            }
            Action::Rewrite(target) => {
                self.filters.rewritten.fetch_add(1, Relaxed);
                trace.source = TraceSource::Rewrite;
                if recursion {
                    return Some(self.slow(Job::Rewrite(target.into()), buf, len));
                }
                // No recursion for this client: the CNAME alone.
                let mut w = wire::ResponseWriter::new(buf, &meta, limit);
                w.push(
                    Section::Answer,
                    Owner::Question(0),
                    TYPE_CNAME,
                    FILTER_TTL,
                    target,
                );
                Some(Step::Done(Some(w.finish())))
            }
            Action::RewriteIp(ip) => {
                self.filters.rewritten.fetch_add(1, Relaxed);
                trace.source = TraceSource::Rewrite;
                // Same shape as a custom-IP block: A or AAAA, NODATA for the other family.
                let (v4, v6) = match ip {
                    IpAddr::V4(a) => (Some(a), None),
                    IpAddr::V6(a) => (None, Some(a)),
                };
                Some(Step::Done(Some(block_response(
                    buf,
                    &meta,
                    qtype,
                    BlockMode::CustomIp { v4, v6 },
                    limit,
                    recursion,
                ))))
            }
        }
    }
}

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;

fn response_limit(meta: &wire::QueryMeta, transport: Transport) -> usize {
    match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::EDNS_UDP)),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    }
}

/// Blocked answer per mode (docs/10 §1.4).
fn block_response(
    buf: &mut [u8],
    meta: &wire::QueryMeta,
    qtype: u16,
    mode: BlockMode,
    limit: usize,
    recursion: bool,
) -> usize {
    let mut w = wire::ResponseWriter::new(buf, meta, limit);
    w.set_recursion_available(recursion);
    let (v4, v6) = match mode {
        BlockMode::NxDomain => {
            w.set_rcode(wire::rcode::NXDOMAIN);
            return w.finish();
        }
        BlockMode::Refused => {
            w.set_rcode(wire::rcode::REFUSED);
            return w.finish();
        }
        BlockMode::ZeroIp => (Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED)),
        BlockMode::NoData => (None, None),
        BlockMode::CustomIp { v4, v6 } => (v4, v6),
    };
    match qtype {
        TYPE_A => {
            if let Some(a) = v4 {
                w.push(
                    Section::Answer,
                    Owner::Question(0),
                    TYPE_A,
                    FILTER_TTL,
                    &a.octets(),
                );
            }
        }
        TYPE_AAAA => {
            if let Some(a) = v6 {
                w.push(
                    Section::Answer,
                    Owner::Question(0),
                    TYPE_AAAA,
                    FILTER_TTL,
                    &a.octets(),
                );
            }
        }
        _ => {}
    }
    w.finish()
}

/// Runs slow-path work and returns the response bytes.
async fn run(
    engine: &Engine,
    job: Job,
    query: &[u8],
    transport: Transport,
    peer: SocketAddr,
) -> Option<Vec<u8>> {
    let job = match job {
        Job::Update(update) => return update.forward().await,
        other => other,
    };
    let resolver = engine.resolver.as_ref()?;
    match job {
        Job::Upstream(upstream) => {
            resolver
                .resolve_for(query, transport, &upstream, false, Some(peer.ip()))
                .await
        }
        Job::Rewrite(target) => {
            resolver
                .resolve_rewrite(query, transport, &target, FILTER_TTL)
                .await
        }
        Job::Alias(alias) => resolver.resolve_alias(query, transport, &alias).await,
        Job::Private(upstream) => {
            resolver
                .resolve_for(query, transport, &upstream, true, Some(peer.ip()))
                .await
        }
        Job::Update(_) => None,
    }
}

/// Query-log sampling (`[telemetry] sample_percent`): `percent` of every 100 queries.
fn sampled(percent: u32) -> bool {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    percent >= 100 || SEQ.fetch_add(1, Relaxed) % 100 < percent
}

/// `logging.ignore_monitoring`: the question is one of the monitoring probes' names (C32). The
/// names end with the root label, so a prefix match is an exact (case-insensitive) match.
fn monitoring(tuned: &Tuned, response: &[u8]) -> bool {
    tuned.monitoring_names.iter().any(|name| {
        response
            .get(12..12 + name.len())
            .is_some_and(|q| q.eq_ignore_ascii_case(name))
    })
}

/// Last touches on a written response (docs/16 A13): ANY → HINFO "RFC8482", then the EDNS options
/// (NSID, cookie, EDE, keepalive, padding). Records the EDE sent in `trace`.
fn complete(
    (req, tuned): (&Request, &Tuned),
    buf: &mut [u8],
    out: usize,
    peer: SocketAddr,
    protocol: Protocol,
    trace: &mut Trace,
) -> usize {
    let mut out = out;
    if let (true, 255, Some(meta)) = (tuned.refuse_any, req.qtype, &req.meta) {
        out = edns::refuse_any(buf, out, meta, req.qtype, wire::CLASSIC_UDP);
    }
    let ede = trace.local_ede;
    if trace.ede.is_none() && tuned.extended_errors && req.present {
        trace.ede = ede;
    }
    edns::finish(req, tuned, buf, out, peer.ip(), protocol, ede)
}

/// A per-client resolution slot (`[recursion] max_inflight_per_client`); `Err` = REFUSED written.
fn client_slot(
    tuned: &Tuned,
    peer: SocketAddr,
    buf: &mut [u8],
    len: usize,
) -> Result<ClientSlot, Option<usize>> {
    ClientSlot::acquire(peer.ip(), tuned.max_inflight_per_client).ok_or_else(|| refused(buf, len))
}

fn refused(buf: &mut [u8], len: usize) -> Option<usize> {
    let meta = wire::parse_query(&buf[..len]).ok()?.meta();
    Some(wire::error_response(buf, &meta, wire::rcode::REFUSED))
}

/// RRL on a UDP response written in `buf[..out]`: `None` = drop it.
fn rate_limit(
    engine: &Engine,
    tuned: &Tuned,
    peer: SocketAddr,
    buf: &mut [u8],
    out: usize,
) -> Option<usize> {
    let Some(rrl) = &engine.rrl else {
        return Some(out);
    };
    match rrl.check(&tuned.rrl, peer.ip(), &buf[..out]) {
        crate::rrl::Verdict::Send => Some(out),
        crate::rrl::Verdict::Drop => None,
        crate::rrl::Verdict::Truncate => Some(crate::rrl::truncate(buf, out)),
    }
}

fn servfail(buf: &mut [u8], len: usize) -> Option<usize> {
    let meta = wire::parse_query(&buf[..len]).ok()?.meta();
    Some(wire::error_response(buf, &meta, wire::rcode::SERVFAIL))
}

/// One UDP datagram through the engine (shared by every receive loop: plain, `recvmmsg`, `io_uring`).
pub enum Datagram {
    /// Answer ready in `buf[..len]`: already counted, logged and rate limited.
    Now(usize),
    /// Slow path to run off the receive loop; [`Pending::finish`] yields the bytes to send.
    Later(Box<Pending>),
    /// Nothing to send (dropped, or rate limited away).
    Nothing,
}

/// A query waiting for the resolver (owns a copy of the query: the receive buffer is reused).
pub struct Pending {
    job: Job,
    permit: OwnedSemaphorePermit,
    slot: ClientSlot,
    req: Request,
    query: Vec<u8>,
    peer: SocketAddr,
    at: SystemTime,
    started: Instant,
    trace: Trace,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Pending {
    /// Resolves, counts, logs and rate limits; `None` = nothing to send.
    pub async fn finish(self, engine: &Engine) -> Option<Vec<u8>> {
        let Self {
            job,
            permit,
            slot,
            req,
            query,
            peer,
            at,
            started,
            mut trace,
        } = self;
        let response = run(engine, job, &query, Transport::Udp, peer).await;
        drop((permit, slot));
        let tuned = tuning::get();
        let tuned = &tuned.1;
        let response = response.map(|mut response| {
            trace.ede = edns::ede_of(&response);
            let n = response.len();
            response.resize(UDP_BUF.max(n), 0); // room for the EDNS options
            let n = complete(
                (&req, tuned),
                &mut response,
                n,
                peer,
                Protocol::Udp,
                &mut trace,
            );
            response.truncate(n);
            response
        });
        STATS.record(&peer, false, response.as_deref());
        let mut response = response?;
        engine.log(at, started, peer, Protocol::Udp, &response, trace, tuned);
        let n = response.len();
        let n = rate_limit(engine, tuned, peer, &mut response, n)?;
        response.truncate(n);
        Some(response)
    }

    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
}

/// Fast path in place (no allocation on a hit); a miss becomes a [`Datagram::Later`].
pub fn datagram(engine: &Engine, buf: &mut [u8], len: usize, peer: SocketAddr) -> Datagram {
    let (at, started, mut trace) = (SystemTime::now(), Instant::now(), Trace::default());
    let tuned = tuning::get();
    let (req, tuned) = (edns::scan(&buf[..len]), &tuned.1);
    let ctx = (&req, tuned);
    let out = match engine.handle(buf, len, Protocol::Udp, peer, None, &mut trace, ctx) {
        Step::Done(out) => out,
        Step::Resolve(job, permit) => match client_slot(tuned, peer, buf, len) {
            Ok(slot) => {
                return Datagram::Later(Box::new(Pending {
                    job,
                    permit,
                    slot,
                    req,
                    query: buf[..len].to_vec(),
                    peer,
                    at,
                    started,
                    trace,
                }));
            }
            Err(out) => out,
        },
    };
    let out = out.map(|n| complete(ctx, buf, n, peer, Protocol::Udp, &mut trace));
    STATS.record(&peer, false, out.map(|n| &buf[..n]));
    let Some(out) = out else {
        return Datagram::Nothing;
    };
    engine.log(at, started, peer, Protocol::Udp, &buf[..out], trace, tuned);
    rate_limit(engine, tuned, peer, buf, out).map_or(Datagram::Nothing, Datagram::Now)
}

/// Portable receive loop (one datagram per syscall), used where batching is not available.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub async fn udp_loop(socket: Arc<UdpSocket>, engine: Arc<Engine>) {
    let mut buf = [0u8; UDP_BUF];
    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "udp recv");
                continue;
            }
        };
        match datagram(&engine, &mut buf, len, peer) {
            Datagram::Now(n) => {
                if let Err(e) = socket.send_to(&buf[..n], peer).await {
                    tracing::debug!(%peer, error = %e, "udp send");
                }
            }
            Datagram::Later(pending) => {
                let (engine, socket) = (Arc::clone(&engine), Arc::clone(&socket));
                tokio::spawn(async move {
                    let peer = pending.peer();
                    if let Some(response) = (*pending).finish(&engine).await {
                        if let Err(e) = socket.send_to(&response, peer).await {
                            tracing::debug!(%peer, error = %e, "udp send");
                        }
                    }
                });
            }
            Datagram::Nothing => {}
        }
    }
}
pub async fn tcp(addr: SocketAddr, engine: Arc<Engine>) -> anyhow::Result<()> {
    let listener = crate::udp::bind_tcp(addr).with_context(|| format!("tcp bind {addr}"))?;
    tracing::info!(%addr, "tcp listening");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // EMFILE and friends are transient: never take UDP down with TCP.
                tracing::warn!(error = %e, "tcp accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(slot) = TcpSlot::acquire() else {
            continue; // over `max_tcp_connections`: closed at once
        };
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(e) = serve_stream(stream, peer, &engine, Protocol::Tcp, None, false).await {
                tracing::debug!(%peer, error = %e, "tcp connection closed");
            }
            drop(slot);
        });
    }
}

/// Answers one query read from a stream transport (TCP, `DoT`, `DoH`, DoQ): the response is written
/// into `buf` (sized for 64 KiB), counted and logged. `None` = no answer.
pub async fn answer(
    engine: &Engine,
    buf: &mut [u8],
    len: usize,
    peer: SocketAddr,
    protocol: Protocol,
    client_id: Option<&str>,
) -> Option<usize> {
    let (at, started, mut trace) = (SystemTime::now(), Instant::now(), Trace::default());
    match protocol {
        Protocol::Dot => STATS.dot_query(),
        Protocol::Doh => STATS.doh_query(),
        Protocol::Doq => STATS.doq_query(),
        Protocol::Udp | Protocol::Tcp => {}
    }
    let tuned = tuning::get();
    let (req, tuned) = (edns::scan(&buf[..len]), &tuned.1);
    let ctx = (&req, tuned);
    let out = match engine.handle(buf, len, protocol, peer, client_id, &mut trace, ctx) {
        Step::Done(out) => out,
        Step::Resolve(job, _permit) => match client_slot(tuned, peer, buf, len) {
            Ok(_slot) => run(engine, job, &buf[..len], Transport::Tcp, peer)
                .await
                .and_then(|response| {
                    trace.ede = edns::ede_of(&response);
                    buf.get_mut(..response.len())?.copy_from_slice(&response);
                    Some(response.len())
                }),
            Err(out) => out,
        },
    };
    let out = out.map(|n| complete(ctx, buf, n, peer, protocol, &mut trace));
    STATS.record(&peer, true, out.map(|n| &buf[..n]));
    engine.log(at, started, peer, protocol, &buf[..out?], trace, tuned);
    out
}

/// RFC 1035 §4.2.2 / RFC 7766 (and RFC 7858 over TLS): 2-byte length prefix, several queries per
/// connection; AXFR/IXFR stream straight back (`XoT` over `DoT`, RFC 9103).
pub async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    engine: &Engine,
    protocol: Protocol,
    client_id: Option<&str>,
    client_cert: bool,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    loop {
        // `DoT` idle time follows `[tls] tcp_idle_secs` (announced in edns-tcp-keepalive).
        let idle = if protocol == Protocol::Dot {
            tuning::get().1.dot_idle
        } else {
            TCP_IDLE
        };
        let Ok(read) = timeout(idle, stream.read_u16()).await else {
            return Ok(());
        };
        let len = usize::from(read?);
        timeout(TCP_IO, stream.read_exact(&mut buf[..len])).await??;
        // AXFR/IXFR: multi-message answer straight to the stream (docs/12 §4). Denied clients go
        // through the normal path, which answers REFUSED.
        if crate::xfr::transfer_qtype(&buf[..len]).is_some()
            && !tuning::get().1.acl_deny.contains(peer.ip())
        {
            let (view, inherit) = engine.views.pick(peer.ip());
            // XoT (RFC 9103) only when enabled, with a client certificate under mutual TLS
            // (`require_tsig_for_transfer` is enforced by `xfr::plan`).
            let tuned = tuning::get();
            if protocol == Protocol::Dot
                && (!tuned.1.xot || (tuned.1.xot_mutual_tls && !client_cert))
            {
                let Some(out) = refused(&mut buf, len) else {
                    return Ok(());
                };
                write_framed(&mut stream, &buf[..out]).await?;
                continue;
            }
            engine
                .transfers
                .serve_axfr(&mut stream, &buf[..len], peer, view, inherit)
                .await?;
            continue;
        }
        let Some(out) = answer(engine, &mut buf, len, peer, protocol, client_id).await else {
            return Ok(());
        };
        write_framed(&mut stream, &buf[..out]).await?;
    }
}

/// One length-prefixed message (RFC 1035 §4.2.2), bounded by [`TCP_IO`].
async fn write_framed<S: AsyncWrite + Unpin>(stream: &mut S, msg: &[u8]) -> anyhow::Result<()> {
    let prefix = u16::try_from(msg.len())?.to_be_bytes();
    timeout(TCP_IO, async {
        stream.write_all(&prefix).await?;
        stream.write_all(msg).await?;
        stream.flush().await
    })
    .await??;
    Ok(())
}

/// A TLS acceptor and the runtime snapshot it was built from.
type Built = (
    Arc<(Arc<crate::runtime::Runtime>, Tuned)>,
    tokio_rustls::TlsAcceptor,
);

/// Accepts TLS connections (bounded, handshake under a timeout); `serve` runs each one. The TLS
/// settings follow the runtime (`[tls] min_version`, `session_resumption`, `XoT` mTLS): the config
/// is rebuilt when the runtime changes.
pub async fn tls_accept_loop<F, Fut>(
    addr: SocketAddr,
    what: &'static str,
    certs: Arc<crate::tls::Certs>,
    alpn: &'static [&'static [u8]],
    serve: F,
) -> anyhow::Result<()>
where
    F: Fn(tokio_rustls::server::TlsStream<tokio::net::TcpStream>, SocketAddr) -> Fut
        + Clone
        + Send
        + 'static,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let listener = crate::udp::bind_tcp(addr).with_context(|| format!("{what} bind {addr}"))?;
    tracing::info!(%addr, "{what} listening");
    let mut current: Option<Built> = None;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "{what} accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(slot) = TcpSlot::acquire() else {
            continue; // over `max_tcp_connections`: closed at once
        };
        let tuned = tuning::get();
        let acceptor = match &current {
            Some((t, acceptor)) if Arc::ptr_eq(t, &tuned) => acceptor.clone(),
            _ => {
                let acceptor =
                    tokio_rustls::TlsAcceptor::from(Arc::new(certs.stream_config(alpn, &tuned.1)?));
                current = Some((tuned, acceptor.clone()));
                acceptor
            }
        };
        let serve = serve.clone();
        tokio::spawn(async move {
            if let Ok(Ok(tls)) = timeout(TCP_IO, acceptor.accept(stream)).await {
                if let Err(e) = serve(tls, peer).await {
                    tracing::debug!(%peer, error = %e, "{what} connection closed");
                }
            }
            drop(slot);
        });
    }
}

/// DNS over TLS (RFC 7858). The client ID is the first SNI label (docs/12 §5).
pub async fn dot(
    addr: SocketAddr,
    engine: Arc<Engine>,
    certs: Arc<crate::tls::Certs>,
) -> anyhow::Result<()> {
    tls_accept_loop(addr, "dot", certs, &[b"dot"], move |tls, peer| {
        let engine = Arc::clone(&engine);
        async move {
            let session = tls.get_ref().1;
            let id = crate::tls::client_id(session.server_name()).map(str::to_owned);
            // Verified by the internal CA when `xot_mutual_tls` (see `Certs::stream_config`).
            let client_cert = session.peer_certificates().is_some_and(|c| !c.is_empty());
            serve_stream(
                tls,
                peer,
                &engine,
                Protocol::Dot,
                id.as_deref(),
                client_cert,
            )
            .await
        }
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, RecordType};

    fn respond(qtype: RecordType, mode: BlockMode) -> Message {
        let mut q = Message::new(7, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("ads.example.").expect("name"),
            qtype,
        ));
        let bytes = q.to_vec().expect("encode");
        let mut buf = vec![0u8; 512];
        buf[..bytes.len()].copy_from_slice(&bytes);
        let meta = wire::parse_query(&bytes).expect("query").meta();
        let len = block_response(&mut buf, &meta, u16::from(qtype), mode, 512, true);
        Message::from_vec(&buf[..len]).expect("decode")
    }

    #[test]
    fn block_modes_answer_per_contract() {
        let m = respond(RecordType::A, BlockMode::ZeroIp);
        assert!(matches!(&m.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        assert_eq!(m.answers[0].ttl, FILTER_TTL);
        let m = respond(
            RecordType::AAAA,
            BlockMode::CustomIp {
                v4: Some(Ipv4Addr::LOCALHOST),
                v6: None,
            },
        );
        assert_eq!(m.answers.len(), 0, "no custom IPv6: NODATA");
        assert_eq!(
            respond(RecordType::MX, BlockMode::ZeroIp)
                .metadata
                .response_code,
            ResponseCode::NoError
        );
        assert_eq!(
            respond(RecordType::A, BlockMode::NxDomain)
                .metadata
                .response_code,
            ResponseCode::NXDomain
        );
        assert_eq!(
            respond(RecordType::A, BlockMode::Refused)
                .metadata
                .response_code,
            ResponseCode::Refused
        );
    }
}
