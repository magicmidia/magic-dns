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

use crate::acl::CidrSet;
use crate::filter::Filters;
use crate::stats::STATS;
use crate::telemetry::{Event, Protocol, Source as TraceSource, Telemetry, Trace};
use magic_dns_core::wire::{Owner, Section};
use magic_dns_filter::{Action, BlockMode, Source};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

pub const UDP_BUF: usize = 4096;
/// RFC 7766 §6.2.3: idle connections are closed; every read/write is bounded too.
const TCP_IDLE: Duration = Duration::from_secs(10);
const TCP_IO: Duration = Duration::from_secs(5);
/// Each connection holds a 64 KiB buffer: cap them so a flood cannot exhaust memory.
const MAX_TCP_CONNECTIONS: usize = 512;

/// Everything a listener needs to answer a query.
#[derive(Debug)]
pub struct Engine {
    pub store: Arc<Store>,
    pub resolver: Option<Arc<Resolver>>,
    pub allow: CidrSet,
    pub inflight: Arc<Semaphore>,
    pub filters: Arc<Filters>,
    /// Query logs (docs/11); `None` when `[telemetry] enabled = false`.
    pub telemetry: Option<Arc<Telemetry>>,
    /// `DNSTap` output (docs/11 §8), opt-in.
    pub dnstap: Option<Arc<crate::dnstap::Tap>>,
    /// Zone transfers / NOTIFY (docs/12 §4).
    pub transfers: Arc<crate::xfr::Transfers>,
    /// Query ACL (docs/12 §6): `deny` wins; a non-empty `allow` refuses everyone else.
    pub acl_allow: CidrSet,
    pub acl_deny: CidrSet,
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
    /// `[acl] deny` (docs/12 §6): wins over everything, zone transfers included.
    fn denied(&self, ip: std::net::IpAddr) -> bool {
        self.acl_deny.contains(ip)
    }

    fn handle(
        &self,
        buf: &mut [u8],
        len: usize,
        protocol: Protocol,
        peer: SocketAddr,
        client_id: Option<&str>,
        trace: &mut Trace,
    ) -> Step {
        let transport = if protocol == Protocol::Udp {
            Transport::Udp
        } else {
            Transport::Tcp
        };
        let ip = peer.ip();
        if self.denied(ip) || (!self.acl_allow.is_empty() && !self.acl_allow.contains(ip)) {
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
        let recursion = self.resolver.is_some() && self.allow.contains(peer.ip());
        if let Some(step) = self.filter(buf, len, transport, peer, client_id, recursion, trace) {
            return step;
        }
        let (view, inherit) = self.views.pick(ip);
        // Catalog zones (RFC 9432 §7): only their transfer peers may query them.
        let catalog_peer = |h: &magic_dns_core::store::ArchivedZoneHeader| {
            h.xfr_allow
                .iter()
                .filter_map(|c| crate::acl::Cidr::parse(c.as_str()).ok())
                .any(|c| c.contains(ip))
        };
        match answer_in(
            &self.store,
            view,
            inherit,
            buf,
            len,
            transport,
            recursion,
            &catalog_peer,
        ) {
            Outcome::Respond(n) => Step::Done(Some(n)),
            Outcome::Drop => Step::Done(None),
            // Authoritative feature: every client gets it, recursion ACL or not (needs a resolver).
            Outcome::Upstream(route @ Route::Alias { .. }) => {
                let Some(alias) = alias_target(&self.store, &buf[..len], route) else {
                    return Step::Done(servfail(buf, len));
                };
                // Target in a local zone: straight from LMDB (no upstream, no loop through ourselves).
                if let Some(n) = alias_local(&self.store, view, buf, len, transport, &alias) {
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

    /// Queues one query log event (after the response is written; never blocks).
    fn log(
        &self,
        at: SystemTime,
        started: Instant,
        peer: SocketAddr,
        protocol: Protocol,
        response: &[u8],
        trace: Trace,
    ) {
        if let Some(tap) = &self.dnstap {
            tap.record(peer, protocol, at, response, trace.log);
        }
        if let Some(telemetry) = &self.telemetry {
            if let Some(event) = Event::new(at, started, peer, protocol, response, trace) {
                telemetry.record(event);
            }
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
async fn run(engine: &Engine, job: Job, query: &[u8], transport: Transport) -> Option<Vec<u8>> {
    let job = match job {
        Job::Update(update) => return update.forward().await,
        other => other,
    };
    let resolver = engine.resolver.as_ref()?;
    match job {
        Job::Upstream(upstream) => resolver.resolve(query, transport, &upstream).await,
        Job::Rewrite(target) => {
            resolver
                .resolve_rewrite(query, transport, &target, FILTER_TTL)
                .await
        }
        Job::Alias(alias) => resolver.resolve_alias(query, transport, &alias).await,
        Job::Private(upstream) => {
            resolver
                .resolve_scoped(query, transport, &upstream, true)
                .await
        }
        Job::Update(_) => None,
    }
}

fn refused(buf: &mut [u8], len: usize) -> Option<usize> {
    let meta = wire::parse_query(&buf[..len]).ok()?.meta();
    Some(wire::error_response(buf, &meta, wire::rcode::REFUSED))
}

/// RRL on a UDP response written in `buf[..out]`: `None` = drop it.
fn rate_limit(engine: &Engine, peer: SocketAddr, buf: &mut [u8], out: usize) -> Option<usize> {
    let Some(rrl) = &engine.rrl else {
        return Some(out);
    };
    match rrl.check(peer.ip(), &buf[..out]) {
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
            query,
            peer,
            at,
            started,
            trace,
        } = self;
        let response = run(engine, job, &query, Transport::Udp).await;
        drop(permit);
        STATS.record(&peer, false, response.as_deref());
        let mut response = response?;
        engine.log(at, started, peer, Protocol::Udp, &response, trace);
        let n = response.len();
        let n = rate_limit(engine, peer, &mut response, n)?;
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
    let out = match engine.handle(buf, len, Protocol::Udp, peer, None, &mut trace) {
        Step::Done(out) => out,
        Step::Resolve(job, permit) => {
            return Datagram::Later(Box::new(Pending {
                job,
                permit,
                query: buf[..len].to_vec(),
                peer,
                at,
                started,
                trace,
            }));
        }
    };
    STATS.record(&peer, false, out.map(|n| &buf[..n]));
    let Some(out) = out else {
        return Datagram::Nothing;
    };
    engine.log(at, started, peer, Protocol::Udp, &buf[..out], trace);
    rate_limit(engine, peer, buf, out).map_or(Datagram::Nothing, Datagram::Now)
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
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        // Back-pressure: stop accepting while every slot is busy.
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Ok(());
        };
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // EMFILE and friends are transient: never take UDP down with TCP.
                tracing::warn!(error = %e, "tcp accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let engine = Arc::clone(&engine);
        tokio::spawn(async move {
            if let Err(e) = serve_stream(stream, peer, &engine, Protocol::Tcp, None).await {
                tracing::debug!(%peer, error = %e, "tcp connection closed");
            }
            drop(permit);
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
    let out = match engine.handle(buf, len, protocol, peer, client_id, &mut trace) {
        Step::Done(out) => out,
        Step::Resolve(job, _permit) => run(engine, job, &buf[..len], Transport::Tcp)
            .await
            .and_then(|response| {
                buf.get_mut(..response.len())?.copy_from_slice(&response);
                Some(response.len())
            }),
    };
    STATS.record(&peer, true, out.map(|n| &buf[..n]));
    engine.log(at, started, peer, protocol, &buf[..out?], trace);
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
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; usize::from(u16::MAX)];
    loop {
        let Ok(read) = timeout(TCP_IDLE, stream.read_u16()).await else {
            return Ok(());
        };
        let len = usize::from(read?);
        timeout(TCP_IO, stream.read_exact(&mut buf[..len])).await??;
        // AXFR/IXFR: multi-message answer straight to the stream (docs/12 §4). Denied clients go
        // through the normal path, which answers REFUSED.
        if crate::xfr::transfer_qtype(&buf[..len]).is_some() && !engine.denied(peer.ip()) {
            let (view, inherit) = engine.views.pick(peer.ip());
            engine
                .transfers
                .serve_axfr(&mut stream, &buf[..len], peer, view, inherit)
                .await?;
            continue;
        }
        let Some(out) = answer(engine, &mut buf, len, peer, protocol, client_id).await else {
            return Ok(());
        };
        let prefix = u16::try_from(out)?.to_be_bytes();
        timeout(TCP_IO, async {
            stream.write_all(&prefix).await?;
            stream.write_all(&buf[..out]).await?;
            stream.flush().await
        })
        .await??;
    }
}

/// Accepts TLS connections (bounded, handshake under a timeout); `serve` runs each one.
pub async fn tls_accept_loop<F, Fut>(
    addr: SocketAddr,
    what: &'static str,
    acceptor: tokio_rustls::TlsAcceptor,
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
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Ok(());
        };
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "{what} accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, serve) = (acceptor.clone(), serve.clone());
        tokio::spawn(async move {
            if let Ok(Ok(tls)) = timeout(TCP_IO, acceptor.accept(stream)).await {
                if let Err(e) = serve(tls, peer).await {
                    tracing::debug!(%peer, error = %e, "{what} connection closed");
                }
            }
            drop(permit);
        });
    }
}

/// DNS over TLS (RFC 7858). The client ID is the first SNI label (docs/12 §5).
pub async fn dot(
    addr: SocketAddr,
    engine: Arc<Engine>,
    certs: Arc<crate::tls::Certs>,
) -> anyhow::Result<()> {
    let acceptor =
        tokio_rustls::TlsAcceptor::from(Arc::new(certs.server_config(&[b"dot"], false)?));
    tls_accept_loop(addr, "dot", acceptor, move |tls, peer| {
        let engine = Arc::clone(&engine);
        async move {
            let id = crate::tls::client_id(tls.get_ref().1.server_name()).map(str::to_owned);
            serve_stream(tls, peer, &engine, Protocol::Dot, id.as_deref()).await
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
