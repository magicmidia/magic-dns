//! Upstream transports (docs/09 formats): UDP with TCP fallback, TCP, `DoT` (RFC 7858), `DoH` (RFC 8484),
//! `DoQ` (RFC 9250, `quic://`) and `DoH` over HTTP/3 (`h3://`).
//!
//! Encrypted destinations go through a [`Pool`]: one multiplexed connection per destination (`DoT`
//! with out-of-order IDs, one QUIC stream per query, HTTP/2 and HTTP/3 streams), closed after 30 s
//! idle, reconnected with exponential backoff (100 ms → 5 s). 0-RTT is never used upstream. An
//! optional SPKI pin (base64 SHA-256 of the certificate's `SubjectPublicKeyInfo`) is checked on top of
//! the normal certificate validation.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::time::timeout;

/// Pooled connections idle longer than this are closed (and reopened on the next query).
const IDLE: Duration = Duration::from_secs(30);
/// Connections per destination (docs/16 A6): a second one opens only while the first is busy.
const PER_DESTINATION: usize = 2;
const BACKOFF_MIN: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
const DNS_MESSAGE: &str = "application/dns-message";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls {
        addr: SocketAddr,
        server_name: String,
    },
    Https(String),
    /// DNS over QUIC (RFC 9250): `quic://IP[:853]@hostname`.
    Quic {
        addr: SocketAddr,
        server_name: String,
    },
    /// RFC 8484 over HTTP/3: `h3://host[:443]/path`.
    H3 {
        /// `https://host:port/path`, the request URI.
        url: String,
        host: String,
        port: u16,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("invalid upstream {0:?}")]
    Invalid(String),
    #[error("upstream timed out")]
    Timeout,
    #[error("upstream i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("upstream answer does not match the query")]
    Mismatch,
    /// 0x20: the answer's question differs from ours in letter case only.
    #[error("upstream answer changed the question's case")]
    CaseMismatch,
    #[error("upstream http: {0}")]
    Http(String),
    #[error("upstream tls: {0}")]
    Tls(String),
    #[error("upstream quic: {0}")]
    Quic(String),
    #[error("upstream reconnect backing off")]
    Backoff,
}

fn socket(host: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Some(addr);
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

/// `IP[:port]@hostname` of `tls://` and `quic://`.
fn addr_at_name(rest: &str, port: u16) -> Option<(SocketAddr, String)> {
    let (host, name) = rest.split_once('@')?;
    let name = name.trim();
    if name.is_empty() || ServerName::try_from(name.to_owned()).is_err() {
        return None;
    }
    Some((socket(host, port)?, name.to_owned()))
}

/// `host[:port]/path` of `h3://`; IPv6 literals in brackets.
fn h3_parts(rest: &str) -> Option<(String, u16, String)> {
    let slash = rest.find('/')?;
    let (authority, path) = rest.split_at(slash);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, tail) = v6.split_once(']')?;
        let port = match tail {
            "" => 443,
            t => t.strip_prefix(':')?.parse().ok()?,
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), 443),
        }
    };
    let valid_host = !host.is_empty()
        && !host.contains(['@', '[', ']', ' '])
        && ServerName::try_from(host.clone()).is_ok();
    valid_host.then_some((host, port, path.to_owned()))
}

impl Target {
    /// Parses one destination as defined in docs/09.
    ///
    /// # Errors
    /// [`UpstreamError::Invalid`] for anything outside the documented formats.
    pub fn parse(spec: &str) -> Result<Self, UpstreamError> {
        let invalid = || UpstreamError::Invalid(spec.to_owned());
        let spec = spec.trim();
        if spec.starts_with("https://") {
            return Ok(Self::Https(spec.to_owned()));
        }
        if let Some(rest) = spec.strip_prefix("tls://") {
            let (addr, server_name) = addr_at_name(rest, 853).ok_or_else(invalid)?;
            return Ok(Self::Tls { addr, server_name });
        }
        if let Some(rest) = spec.strip_prefix("quic://") {
            let (addr, server_name) = addr_at_name(rest, 853).ok_or_else(invalid)?;
            return Ok(Self::Quic { addr, server_name });
        }
        if let Some(rest) = spec.strip_prefix("h3://") {
            let (host, port, path) = h3_parts(rest).ok_or_else(invalid)?;
            let authority = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            return Ok(Self::H3 {
                url: format!("https://{authority}{path}"),
                host,
                port,
            });
        }
        if let Some(rest) = spec.strip_prefix("tcp://") {
            return socket(rest, 53).map(Self::Tcp).ok_or_else(invalid);
        }
        socket(spec, 53).map(Self::Udp).ok_or_else(invalid)
    }

    /// `tls://`, `https://`, `quic://` and `h3://` (never cleartext).
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        !matches!(self, Self::Udp(_) | Self::Tcp(_))
    }
}

/// Response matches query: same ID and same question section (anti-spoofing, RFC 5452 §9.1).
/// `exact_case`: the question must come back byte for byte (DNS 0x20).
fn matches(query: &[u8], response: &[u8], exact_case: bool) -> bool {
    if response.len() < 12
        || query.len() < 12
        || response[..2] != query[..2]
        || response[2] & 0x80 == 0
    {
        return false;
    }
    question_end(query).is_some_and(|end| {
        response.len() >= end
            && if exact_case {
                response[12..end] == query[12..end]
            } else {
                response[12..end].eq_ignore_ascii_case(&query[12..end])
            }
    })
}

fn question_end(msg: &[u8]) -> Option<usize> {
    let mut pos = 12;
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1 + len;
        if len == 0 {
            return (msg.len() >= pos + 4).then_some(pos + 4);
        }
    }
}

/// Health of one forwarder (`Resolver::upstream_health`, local alerts B1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamHealth {
    /// The destination as configured.
    pub target: String,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    /// Smoothed round trip of the successful exchanges (EWMA 1/8).
    pub rtt: Option<Duration>,
}

#[derive(Clone)]
enum Conn {
    Dot(Arc<DotConn>),
    Quic(quinn::Connection),
    H3 {
        conn: quinn::Connection,
        send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    },
}

impl Conn {
    fn alive(&self) -> bool {
        match self {
            Self::Dot(c) => !c.dead.load(Relaxed),
            Self::Quic(conn) | Self::H3 { conn, .. } => conn.close_reason().is_none(),
        }
    }

    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dot(a), Self::Dot(b)) => Arc::ptr_eq(a, b),
            (
                Self::Quic(a) | Self::H3 { conn: a, .. },
                Self::Quic(b) | Self::H3 { conn: b, .. },
            ) => a.stable_id() == b.stable_id(),
            _ => false,
        }
    }
}

/// A pooled connection and its exchanges in flight.
struct Pooled {
    conn: Conn,
    busy: Arc<AtomicU32>,
}

/// One exchange in flight on a pooled connection.
struct Busy(Arc<AtomicU32>);

impl Busy {
    fn on(busy: &Arc<AtomicU32>) -> Self {
        busy.fetch_add(1, Relaxed);
        Self(Arc::clone(busy))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

#[derive(Default)]
struct Slot {
    conns: Vec<Pooled>,
    failures: u32,
    retry_at: Option<Instant>,
}

/// Upstream connections and forwarder health, shared by every resolution.
pub struct Pool {
    roots: Arc<RootCertStore>,
    slots: Mutex<HashMap<String, Slot>>,
    /// `reqwest` pools HTTP/2 connections itself; one client per SPKI pin.
    https: Mutex<HashMap<String, reqwest::Client>>,
    /// QUIC client endpoints (IPv4, IPv6).
    endpoints: Mutex<[Option<quinn::Endpoint>; 2]>,
    health: Mutex<HashMap<String, UpstreamHealth>>,
    connects: AtomicU64,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("connects", &self.connects.load(Relaxed))
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn backoff(failures: u32) -> Duration {
    BACKOFF_MIN
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(BACKOFF_MAX)
}

impl Pool {
    /// `extra_roots`: trust anchors added to the public web PKI (internal CAs).
    #[must_use]
    pub fn new(extra_roots: &[CertificateDer<'static>]) -> Self {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for cert in extra_roots {
            if let Err(e) = roots.add(cert.clone()) {
                tracing::warn!(error = %e, "extra upstream root ignored");
            }
        }
        Self {
            roots: Arc::new(roots),
            slots: Mutex::default(),
            https: Mutex::default(),
            endpoints: Mutex::default(),
            health: Mutex::default(),
            connects: AtomicU64::new(0),
        }
    }

    /// Encrypted connections (`DoT`, `DoQ`, HTTP/3) opened so far.
    #[must_use]
    pub fn connects(&self) -> u64 {
        self.connects.load(Relaxed)
    }

    /// Records the outcome of one forwarder exchange.
    pub fn record(&self, target: &str, outcome: Result<Duration, String>) {
        let mut health = lock(&self.health);
        let h = health
            .entry(target.to_owned())
            .or_insert_with(|| UpstreamHealth {
                target: target.to_owned(),
                ..UpstreamHealth::default()
            });
        match outcome {
            Ok(rtt) => {
                h.consecutive_failures = 0;
                // Smoothed RTT (RFC 6298 alpha = 1/8): one slow answer does not swing the figure.
                h.rtt = Some(h.rtt.map_or(rtt, |old| (old * 7 + rtt) / 8));
            }
            Err(e) => {
                h.consecutive_failures = h.consecutive_failures.saturating_add(1);
                h.last_error = Some(e);
            }
        }
    }

    #[must_use]
    pub fn health(&self) -> Vec<UpstreamHealth> {
        let mut all: Vec<UpstreamHealth> = lock(&self.health).values().cloned().collect();
        all.sort_by(|a, b| a.target.cmp(&b.target));
        all
    }

    /// Sends `query` and returns the raw response. `pin` = SPKI pin of an encrypted destination;
    /// `exact_case` = DNS 0x20 (a UDP answer with another case is retried over TCP).
    ///
    /// # Errors
    /// Transport failure, timeout or a response that does not match the query.
    pub async fn exchange(
        &self,
        target: &Target,
        pin: Option<&str>,
        query: &[u8],
        limit: Duration,
        exact_case: bool,
    ) -> Result<Vec<u8>, UpstreamError> {
        let response = timeout(limit, async {
            match target {
                Target::Udp(addr) => match udp(*addr, query, exact_case).await {
                    // TC=1 (RFC 1035 §4.2.1) or a 0x20 mismatch: retry over TCP.
                    Ok(r) if r.get(2).is_some_and(|f| f & 0x02 != 0) => tcp(*addr, query).await,
                    Err(UpstreamError::CaseMismatch) => tcp(*addr, query).await,
                    other => other,
                },
                Target::Tcp(addr) => tcp(*addr, query).await,
                Target::Https(url) => self.https(url, pin, query).await,
                Target::Tls { .. } | Target::Quic { .. } | Target::H3 { .. } => {
                    self.pooled(target, pin, query).await
                }
            }
        })
        .await
        .map_err(|_| UpstreamError::Timeout)??;
        if matches(query, &response, exact_case) {
            Ok(response)
        } else if matches(query, &response, false) {
            Err(UpstreamError::CaseMismatch)
        } else {
            Err(UpstreamError::Mismatch)
        }
    }

    async fn pooled(
        &self,
        target: &Target,
        pin: Option<&str>,
        query: &[u8],
    ) -> Result<Vec<u8>, UpstreamError> {
        let key = format!("{target:?}|{}", pin.unwrap_or_default());
        // A pooled connection that died under us is replaced once, invisibly to the client.
        for attempt in 0..2 {
            let (conn, reused, busy) = self.checkout(&key, target, pin).await?;
            let result = match &conn {
                Conn::Dot(c) => c.exchange(query).await,
                Conn::Quic(c) => doq(c, query).await,
                Conn::H3 { send, .. } => match target {
                    Target::H3 { url, .. } => h3_post(send.clone(), url, query).await,
                    _ => Err(UpstreamError::Invalid(key.clone())),
                },
            };
            drop(busy);
            match result {
                Ok(r) => return Ok(r),
                Err(e) => {
                    self.discard(&key, &conn);
                    if !reused || attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(UpstreamError::Backoff)
    }

    fn discard(&self, key: &str, conn: &Conn) {
        if let Conn::Dot(c) = conn {
            c.dead.store(true, Relaxed);
        }
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.conns.retain(|p| !p.conn.same(conn));
        }
    }

    /// The least busy live connection to `target` (`true` = reused); a new one when there is none,
    /// or when every pooled one is busy and the pool is below [`PER_DESTINATION`] (unless backing off).
    async fn checkout(
        &self,
        key: &str,
        target: &Target,
        pin: Option<&str>,
    ) -> Result<(Conn, bool, Busy), UpstreamError> {
        let idle = {
            let mut slots = lock(&self.slots);
            let slot = slots.entry(key.to_owned()).or_default();
            slot.conns.retain(|p| p.conn.alive());
            let least = slot.conns.iter().min_by_key(|p| p.busy.load(Relaxed));
            let open_more = slot.conns.len() < PER_DESTINATION
                && least.is_none_or(|p| p.busy.load(Relaxed) > 0)
                && slot.retry_at.is_none_or(|t| Instant::now() >= t);
            match least {
                Some(p) if !open_more => return Ok((p.conn.clone(), true, Busy::on(&p.busy))),
                Some(p) => Some((p.conn.clone(), Arc::clone(&p.busy))),
                None if !open_more => return Err(UpstreamError::Backoff),
                None => None,
            }
        };
        let connected = self.connect(target, pin).await;
        let mut slots = lock(&self.slots);
        let slot = slots.entry(key.to_owned()).or_default();
        match connected {
            Ok(conn) => {
                self.connects.fetch_add(1, Relaxed);
                slot.failures = 0;
                slot.retry_at = None;
                let busy = Arc::new(AtomicU32::new(0));
                let guard = Busy::on(&busy);
                // A racing checkout may have filled the pool: this one then serves this query only.
                if slot.conns.len() < PER_DESTINATION {
                    slot.conns.push(Pooled {
                        conn: conn.clone(),
                        busy,
                    });
                }
                Ok((conn, false, guard))
            }
            Err(e) => {
                slot.failures = slot.failures.saturating_add(1);
                slot.retry_at = Some(Instant::now() + backoff(slot.failures));
                // A busy connection still beats no connection.
                match idle {
                    Some((conn, busy)) => Ok((conn, true, Busy::on(&busy))),
                    None => Err(e),
                }
            }
        }
    }

    async fn connect(&self, target: &Target, pin: Option<&str>) -> Result<Conn, UpstreamError> {
        match target {
            Target::Tls { addr, server_name } => {
                let name = ServerName::try_from(server_name.clone())
                    .map_err(|_| UpstreamError::Invalid(server_name.clone()))?;
                let config = self.client_config(pin, &[b"dot"], false)?;
                let stream = tokio_rustls::TlsConnector::from(config)
                    .connect(name, TcpStream::connect(addr).await?)
                    .await?;
                Ok(Conn::Dot(DotConn::start(stream)))
            }
            Target::Quic { addr, server_name } => Ok(Conn::Quic(
                self.quic(*addr, server_name, pin, b"doq").await?,
            )),
            Target::H3 { host, port, .. } => {
                let addr = tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .next()
                    .ok_or_else(|| UpstreamError::Invalid(host.clone()))?;
                let conn = self.quic(addr, host, pin, b"h3").await?;
                let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .map_err(|e| UpstreamError::Http(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                Ok(Conn::H3 { conn, send })
            }
            other => Err(UpstreamError::Invalid(format!("{other:?}"))),
        }
    }

    async fn quic(
        &self,
        addr: SocketAddr,
        server_name: &str,
        pin: Option<&str>,
        alpn: &[u8],
    ) -> Result<quinn::Connection, UpstreamError> {
        let quic_err = |e: &dyn std::fmt::Display| UpstreamError::Quic(e.to_string());
        let endpoint = self.endpoint(addr.is_ipv6())?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.client_config(
            pin,
            &[alpn],
            true,
        )?)
        .map_err(|e| quic_err(&e))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(IDLE.try_into().map_err(|e| quic_err(&e))?));
        config.transport_config(Arc::new(transport));
        endpoint
            .connect_with(config, addr, server_name)
            .map_err(|e| quic_err(&e))?
            .await
            .map_err(|e| quic_err(&e))
    }

    fn endpoint(&self, v6: bool) -> Result<quinn::Endpoint, UpstreamError> {
        let mut endpoints = lock(&self.endpoints);
        let slot = &mut endpoints[usize::from(v6)];
        if let Some(e) = slot {
            return Ok(e.clone());
        }
        let bind: SocketAddr = if v6 {
            ([0u16; 8], 0).into()
        } else {
            ([0u8; 4], 0).into()
        };
        let endpoint = quinn::Endpoint::client(bind)?;
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// Client TLS settings: web PKI (+ extra roots), optional SPKI pin, no 0-RTT.
    fn client_config(
        &self,
        pin: Option<&str>,
        alpn: &[&[u8]],
        tls13_only: bool,
    ) -> Result<Arc<ClientConfig>, UpstreamError> {
        let tls_err = |e: &dyn std::fmt::Display| UpstreamError::Tls(e.to_string());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = if tls13_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|e| tls_err(&e))?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&self.roots), provider)
                .build()
                .map_err(|e| tls_err(&e))?;
        let mut config = match pin {
            Some(pin) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Pinned::new(verifier, pin)?))
                .with_no_client_auth(),
            None => builder.with_webpki_verifier(verifier).with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config.enable_early_data = false;
        Ok(Arc::new(config))
    }

    async fn https(
        &self,
        url: &str,
        pin: Option<&str>,
        query: &[u8],
    ) -> Result<Vec<u8>, UpstreamError> {
        let client = self.https_client(pin)?;
        let response = client
            .post(url)
            .header("Content-Type", DNS_MESSAGE)
            .header("Accept", DNS_MESSAGE)
            .body(query.to_vec())
            .send()
            .await
            .map_err(|e| UpstreamError::Http(e.to_string()))?;
        if !response.status().is_success() {
            return Err(UpstreamError::Http(response.status().to_string()));
        }
        Ok(response
            .bytes()
            .await
            .map_err(|e| UpstreamError::Http(e.to_string()))?
            .to_vec())
    }

    fn https_client(&self, pin: Option<&str>) -> Result<reqwest::Client, UpstreamError> {
        let key = pin.unwrap_or_default();
        if let Some(c) = lock(&self.https).get(key) {
            return Ok(c.clone());
        }
        let tls = (*self.client_config(pin, &[b"h2", b"http/1.1"], false)?).clone();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .pool_idle_timeout(IDLE)
            .pool_max_idle_per_host(2)
            .build()
            .map_err(|e| UpstreamError::Http(e.to_string()))?;
        lock(&self.https).insert(key.to_owned(), client.clone());
        Ok(client)
    }
}

/// One `DoT` connection shared by concurrent queries (RFC 7858 §3.3: pipelined, answered out of order).
/// Queries get connection-local IDs; the client's ID is put back in the answer.
struct DotConn {
    writer: tokio::sync::Mutex<WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    pending: Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>,
    next_id: AtomicU16,
    dead: AtomicBool,
}

/// Removes a pending ID when its exchange ends (answered, failed or cancelled by a timeout).
struct Pending<'a>(&'a DotConn, u16);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        lock(&self.0.pending).remove(&self.1);
    }
}

impl DotConn {
    fn start(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Arc<Self> {
        let (reader, writer) = tokio::io::split(stream);
        let mut seed = [0u8; 2];
        let _ = getrandom::fill(&mut seed);
        let conn = Arc::new(Self {
            writer: tokio::sync::Mutex::new(writer),
            pending: Mutex::default(),
            next_id: AtomicU16::new(u16::from_be_bytes(seed)),
            dead: AtomicBool::new(false),
        });
        tokio::spawn(Arc::clone(&conn).read_loop(reader));
        conn
    }

    async fn read_loop(
        self: Arc<Self>,
        mut reader: ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    ) {
        loop {
            let Ok(Ok(len)) = timeout(IDLE, reader.read_u16()).await else {
                break;
            };
            let mut msg = vec![0u8; usize::from(len)];
            if reader.read_exact(&mut msg).await.is_err() || msg.len() < 12 {
                break;
            }
            let id = u16::from_be_bytes([msg[0], msg[1]]);
            if let Some(tx) = lock(&self.pending).remove(&id) {
                let _ = tx.send(msg);
            }
        }
        self.dead.store(true, Relaxed);
        lock(&self.pending).clear(); // waiting exchanges fail now instead of at their timeout
    }

    async fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        if query.len() < 12 {
            return Err(UpstreamError::Mismatch);
        }
        let id = self.next_id.fetch_add(1, Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = lock(&self.pending);
            if pending.contains_key(&id) {
                return Err(UpstreamError::Backoff); // 65,536 queries in flight: let another destination try
            }
            pending.insert(id, tx);
        }
        let _pending = Pending(self, id);
        let len = u16::try_from(query.len()).map_err(|_| UpstreamError::Mismatch)?;
        let mut msg = Vec::with_capacity(query.len() + 2);
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(query);
        msg[2..4].copy_from_slice(&id.to_be_bytes());
        let written = {
            let mut w = self.writer.lock().await;
            match w.write_all(&msg).await {
                Ok(()) => w.flush().await,
                Err(e) => Err(e),
            }
        };
        if let Err(e) = written {
            self.dead.store(true, Relaxed);
            return Err(e.into());
        }
        let mut response = rx.await.map_err(|_| {
            UpstreamError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionAborted))
        })?;
        response[..2].copy_from_slice(&query[..2]);
        Ok(response)
    }
}

/// RFC 9250 §4.2: one bidirectional stream per query, 2-byte length prefix, message ID 0.
async fn doq(conn: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let quic_err = |e: &dyn std::fmt::Display| UpstreamError::Quic(e.to_string());
    if query.len() < 12 {
        return Err(UpstreamError::Mismatch);
    }
    let len = u16::try_from(query.len()).map_err(|_| UpstreamError::Mismatch)?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| quic_err(&e))?;
    let mut msg = Vec::with_capacity(query.len() + 2);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(query);
    msg[2..4].fill(0);
    send.write_all(&msg).await.map_err(|e| quic_err(&e))?;
    send.finish().map_err(|e| quic_err(&e))?;
    let data = recv
        .read_to_end(2 + 65_535)
        .await
        .map_err(|e| quic_err(&e))?;
    let size = usize::from(u16::from_be_bytes([
        *data.first().ok_or(UpstreamError::Mismatch)?,
        *data.get(1).ok_or(UpstreamError::Mismatch)?,
    ]));
    let mut response = data
        .get(2..2 + size)
        .filter(|r| r.len() >= 12)
        .ok_or(UpstreamError::Mismatch)?
        .to_vec();
    response[..2].copy_from_slice(&query[..2]);
    Ok(response)
}

async fn h3_post(
    mut send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    url: &str,
    query: &[u8],
) -> Result<Vec<u8>, UpstreamError> {
    let http_err = |e: &dyn std::fmt::Display| UpstreamError::Http(e.to_string());
    let request = http::Request::post(url)
        .header(http::header::CONTENT_TYPE, DNS_MESSAGE)
        .header(http::header::ACCEPT, DNS_MESSAGE)
        .body(())
        .map_err(|e| http_err(&e))?;
    let mut stream = send.send_request(request).await.map_err(|e| http_err(&e))?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .map_err(|e| http_err(&e))?;
    stream.finish().await.map_err(|e| http_err(&e))?;
    let response = stream.recv_response().await.map_err(|e| http_err(&e))?;
    if response.status() != http::StatusCode::OK {
        return Err(UpstreamError::Http(response.status().to_string()));
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(|e| http_err(&e))? {
        if body.len() + chunk.remaining() > 65_535 {
            return Err(UpstreamError::Mismatch);
        }
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(body)
}

/// Certificate validation plus an SPKI pin (RFC 7469 style: base64 of SHA-256 of the DER SPKI).
#[derive(Debug)]
struct Pinned {
    inner: Arc<WebPkiServerVerifier>,
    pin: Vec<u8>,
}

impl Pinned {
    fn new(inner: Arc<WebPkiServerVerifier>, pin: &str) -> Result<Self, UpstreamError> {
        use base64::Engine as _;
        let pin = base64::engine::general_purpose::STANDARD
            .decode(pin.trim())
            .ok()
            .filter(|p| p.len() == 32)
            .ok_or_else(|| UpstreamError::Invalid(format!("spki pin {pin:?}")))?;
        Ok(Self { inner, pin })
    }
}

/// base64(SHA-256(SPKI)) of a DER certificate.
///
/// # Errors
/// Unparseable certificate.
pub fn spki_pin(cert: &[u8]) -> Result<String, UpstreamError> {
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::STANDARD.encode(spki_digest(cert)?))
}

fn spki_digest(cert: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    use sha2::Digest as _;
    let (_, parsed) =
        x509_parser::parse_x509_certificate(cert).map_err(|e| UpstreamError::Tls(e.to_string()))?;
    Ok(sha2::Sha256::digest(parsed.tbs_certificate.subject_pki.raw).to_vec())
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let digest = spki_digest(end_entity).map_err(|e| rustls::Error::General(e.to_string()))?;
        if digest == self.pin {
            Ok(verified)
        } else {
            Err(rustls::Error::General("SPKI pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Plain UDP: unrelated datagrams are ignored; `exact_case` (0x20) turns a case-only mismatch into
/// [`UpstreamError::CaseMismatch`] so the caller retries over TCP.
async fn udp(addr: SocketAddr, query: &[u8], exact_case: bool) -> Result<Vec<u8>, UpstreamError> {
    let bind: SocketAddr = if addr.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(addr).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await?;
        // Ignore unrelated/spoofed datagrams until the matching one (or the timeout) arrives.
        if matches(query, &buf[..n], false) {
            if exact_case && !matches(query, &buf[..n], true) {
                return Err(UpstreamError::CaseMismatch);
            }
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn tcp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let mut stream = TcpStream::connect(addr).await?;
    let len = u16::try_from(query.len()).map_err(|_| UpstreamError::Mismatch)?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    let size = usize::from(stream.read_u16().await?);
    let mut buf = vec![0u8; size];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_documented_formats() {
        assert_eq!(
            Target::parse("192.0.2.53").expect("v4"),
            Target::Udp("192.0.2.53:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("[2001:db8::53]:5353").expect("v6"),
            Target::Udp("[2001:db8::53]:5353".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("2001:db8::53").expect("v6"),
            Target::Udp("[2001:db8::53]:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("tcp://192.0.2.53").expect("tcp"),
            Target::Tcp("192.0.2.53:53".parse().expect("a"))
        );
        assert_eq!(
            Target::parse("tls://1.1.1.1@cloudflare-dns.com").expect("tls"),
            Target::Tls {
                addr: "1.1.1.1:853".parse().expect("a"),
                server_name: "cloudflare-dns.com".into()
            }
        );
        assert!(matches!(
            Target::parse("https://dns.example/dns-query"),
            Ok(Target::Https(_))
        ));
        assert_eq!(
            Target::parse("quic://[2001:db8::1]:8853@dns.example").expect("quic"),
            Target::Quic {
                addr: "[2001:db8::1]:8853".parse().expect("a"),
                server_name: "dns.example".into()
            }
        );
        assert_eq!(
            Target::parse("quic://94.140.14.14@dns.adguard-dns.com").expect("quic"),
            Target::Quic {
                addr: "94.140.14.14:853".parse().expect("a"),
                server_name: "dns.adguard-dns.com".into()
            }
        );
        assert_eq!(
            Target::parse("h3://dns.example/dns-query").expect("h3"),
            Target::H3 {
                url: "https://dns.example:443/dns-query".into(),
                host: "dns.example".into(),
                port: 443
            }
        );
        assert!(matches!(
            Target::parse("h3://[::1]:8443/q"),
            Ok(Target::H3 { port: 8443, ref host, .. }) if host == "::1"
        ));
        for bad in [
            "tls://1.1.1.1",
            "nope",
            "quic://1.1.1.1",
            "quic://dns.example@dns.example",
            "quic://1.1.1.1@",
            "h3://dns.example",
            "h3://:443/q",
            "h3://dns.example:x/q",
            "h3://user@dns.example/q",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
        assert!(
            Target::parse("h3://d.example/q")
                .expect("h3")
                .is_encrypted()
        );
        assert!(
            !Target::parse("tcp://192.0.2.1")
                .expect("tcp")
                .is_encrypted()
        );
    }

    #[test]
    fn rejects_responses_with_other_ids_or_questions() {
        let q =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01".to_vec();
        let mut r = q.clone();
        r[2] |= 0x80;
        assert!(matches(&q, &r, true));
        r[13] = b'A';
        assert!(matches(&q, &r, false) && !matches(&q, &r, true), "0x20");
        r[0] = 0;
        assert!(!matches(&q, &r, false));
    }

    /// C36: the RTT is smoothed; any failed exchange (a wrong SPKI pin included) marks the target failed.
    #[test]
    fn health_smooths_rtt_and_counts_failures() {
        let pool = Pool::new(&[]);
        pool.record("tls://1.1.1.1@one.one", Ok(Duration::from_millis(80)));
        pool.record("tls://1.1.1.1@one.one", Ok(Duration::from_millis(160)));
        pool.record("tls://1.1.1.1@one.one", Err("SPKI pin mismatch".into()));
        let h = &pool.health()[0];
        assert_eq!(h.rtt, Some(Duration::from_millis(90)));
        assert_eq!(h.consecutive_failures, 1);
    }

    #[test]
    fn backoff_doubles_up_to_five_seconds() {
        assert_eq!(backoff(1), Duration::from_millis(100));
        assert_eq!(backoff(3), Duration::from_millis(400));
        assert_eq!(backoff(10), BACKOFF_MAX);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }
}
