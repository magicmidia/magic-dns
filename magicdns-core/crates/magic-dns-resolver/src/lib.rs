//! Recursive resolver, conditional forwarder and L1 answer cache (Onda 5, docs/02 §5.2 steps 4 and 6).
//!
//! Hot path: [`Resolver::answer_from_cache`] writes a cached answer in place (no allocation).
//! Slow path: [`Resolver::resolve`] forwards (`forward` zones / global forwarders), queries a stub
//! zone's servers, or iterates from the root with QNAME minimization (RFC 9156). hickory-proto is used
//! only here, off the hot path (ADR-009).
//!
//! DNSSEC (docs/12 §3): upstream queries carry DO=1; a client query with DO=1 or AD=1 and CD=0 is
//! validated ([`dnssec`]): secure → AD=1, insecure → no AD, bogus → SERVFAIL + EDE 6.

pub mod cache;
pub mod dnssec;
pub mod upstream;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
use magic_dns_core::resolve::{Transport, Upstream};
use magic_dns_core::wire::{self, Owner, QueryMeta, Section};
use moka::sync::Cache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use cache::{AnswerCache, Entry, Freshness, Rec};
pub use dnssec::Validation;
use upstream::{Target, exchange};

/// Header flag bits in byte 3 (RFC 4035 §3.2): Authentic Data, Checking Disabled.
const FLAG_CD: u8 = 0x10;
/// Extended DNS Error "DNSSEC Bogus" (RFC 8914 §4.7).
const EDE_DNSSEC_BOGUS: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_CNAME: u16 = 5;
const MAX_TTL: u32 = 86_400;
/// Negative answers: RFC 2308 §5 recommends 1–3 hours.
const MAX_NEGATIVE_TTL: u32 = 10_800;
/// Upper bound of upstream queries per client query (iteration + NS lookups + CNAME chasing).
const QUERY_BUDGET: u32 = 64;
const MAX_CNAME_CHAIN: u8 = 8;

/// IANA root server addresses (IPv4), the default hints.
pub const ROOT_HINTS_V4: [Ipv4Addr; 13] = [
    Ipv4Addr::new(198, 41, 0, 4),
    Ipv4Addr::new(170, 247, 170, 2),
    Ipv4Addr::new(192, 33, 4, 12),
    Ipv4Addr::new(199, 7, 91, 13),
    Ipv4Addr::new(192, 203, 230, 10),
    Ipv4Addr::new(192, 5, 5, 241),
    Ipv4Addr::new(192, 112, 36, 4),
    Ipv4Addr::new(198, 97, 190, 53),
    Ipv4Addr::new(192, 36, 148, 17),
    Ipv4Addr::new(192, 58, 128, 30),
    Ipv4Addr::new(193, 0, 14, 129),
    Ipv4Addr::new(199, 7, 83, 42),
    Ipv4Addr::new(202, 12, 27, 33),
];

#[derive(Debug, Clone)]
pub struct Config {
    /// When set, recursion is delegated to these upstreams instead of iterating from the root.
    pub forwarders: Vec<String>,
    pub root_hints: Vec<IpAddr>,
    /// Port used for iterative queries (53; tests use another).
    pub iterative_port: u16,
    pub cache_entries: u64,
    pub serve_stale: Duration,
    /// DNS64 /96 prefix (RFC 6147), e.g. `64:ff9b::`.
    pub dns64_prefix: Option<Ipv6Addr>,
    pub query_timeout: Duration,
    /// Validate DNSSEC for clients that ask (DO=1 or AD=1, CD=0). `[recursion] dnssec_validation`.
    pub dnssec_validation: bool,
    /// Root-zone trust anchors (DNSKEY RDATA); empty = every answer is insecure.
    pub trust_anchors: Vec<DNSKEY>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            forwarders: Vec::new(),
            root_hints: ROOT_HINTS_V4.iter().copied().map(IpAddr::V4).collect(),
            iterative_port: 53,
            cache_entries: 200_000,
            serve_stale: Duration::from_secs(86_400),
            dns64_prefix: None,
            query_timeout: Duration::from_millis(1500),
            dnssec_validation: true,
            trust_anchors: dnssec::root_anchors(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("no upstream answered")]
    Unreachable,
    #[error("resolution budget exhausted")]
    Budget,
    #[error(transparent)]
    Upstream(#[from] upstream::UpstreamError),
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("resolution deadline exceeded")]
    Deadline,
    #[error("DNSSEC bogus: {0}")]
    Bogus(&'static str),
}

/// What the client asked of DNSSEC for one lookup.
#[derive(Debug, Clone, Copy, Default)]
struct Mode {
    /// CD=0: validate and cache the status (RFC 4035 §4.9; DO only decides whether RRSIGs go back).
    validate: bool,
    /// CD=1: pass data as received (not cached: other clients may not set CD).
    cd: bool,
    /// Answer private to one split-horizon view: never read from nor written to the shared cache.
    private: bool,
}

impl Mode {
    fn of(cfg: &Config, flags: u8, _meta: &QueryMeta) -> Self {
        let cd = flags & FLAG_CD != 0;
        Self {
            validate: cfg.dnssec_validation && !cd,
            cd,
            private: false,
        }
    }
}

#[derive(Debug)]
pub struct Resolver {
    cfg: Config,
    cache: AnswerCache,
    /// zone (lowercase FQDN) → name server addresses learned from referrals.
    delegations: Cache<String, Arc<Vec<IpAddr>>>,
    /// zone (lowercase FQDN) → validated DNSKEYs, or proven unsigned (DNSSEC chain of trust).
    trust_cache: Cache<String, dnssec::Trust>,
    /// Bounds background refreshes (prefetch must not become an unbounded fan-out).
    prefetch_slots: Arc<Semaphore>,
    /// (qname, qtype) recently proven bogus: SERVFAIL without re-running the chain of trust.
    bogus: Cache<(Box<[u8]>, u16), ()>,
    /// (ALIAS target, qtype) whose resolution just failed: SERVFAIL (or stale) without a new fetch.
    alias_failures: Cache<(Box<[u8]>, u16), ()>,
}

/// Short negative caches (RFC 4035 §4.7 suggests a limited bogus cache): long enough to absorb a
/// flood of identical queries, short enough that a fixed zone recovers quickly.
const BOGUS_TTL: Duration = Duration::from_secs(30);
const ALIAS_FAILURE_TTL: Duration = Duration::from_secs(5);

/// Total time a client resolution may take (all upstream queries included). Past it the client gets
/// a stale answer or SERVFAIL, and its in-flight slot is released.
const RESOLVE_DEADLINE: Duration = Duration::from_secs(6);
const PREFETCH_SLOTS: usize = 256;

/// Response size limit for the client transport (same rule as the authoritative path).
fn limit(meta: &QueryMeta, transport: Transport) -> usize {
    match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::EDNS_UDP)),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    }
}

impl Resolver {
    #[must_use]
    pub fn new(cfg: Config) -> Arc<Self> {
        Arc::new(Self {
            cache: AnswerCache::new(cfg.cache_entries, cfg.serve_stale),
            delegations: Cache::builder()
                .max_capacity(50_000)
                .time_to_live(Duration::from_secs(3600))
                .build(),
            // shortcut: fixed 10 min lifetime instead of the DNSKEY/DS TTLs; honor them if key
            // rollovers show up as bogus windows.
            trust_cache: Cache::builder()
                .max_capacity(20_000)
                .time_to_live(Duration::from_secs(600))
                .build(),
            prefetch_slots: Arc::new(Semaphore::new(PREFETCH_SLOTS)),
            bogus: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(BOGUS_TTL)
                .build(),
            alias_failures: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(ALIAS_FAILURE_TTL)
                .build(),
            cfg,
        })
    }

    #[must_use]
    pub fn cache(&self) -> &AnswerCache {
        &self.cache
    }

    /// Hot path: answers from the cache in place (no allocation, no lock). Near-expiry entries are
    /// refreshed in the background once; `upstream` builds the route only then (it allocates).
    /// Returns `None` on a miss (or a stale entry), leaving the query untouched in `buf`.
    pub fn answer_from_cache(
        self: &Arc<Self>,
        buf: &mut [u8],
        len: usize,
        transport: Transport,
        upstream: impl FnOnce(&[u8]) -> Option<Upstream>,
    ) -> Option<usize> {
        let query = wire::parse_query(&buf[..len]).ok()?;
        let entry = self.cache.get(query.qname, query.qtype)?;
        let freshness = entry.freshness();
        if freshness == Freshness::Stale {
            return None;
        }
        let meta = query.meta();
        // A client that wants validation must not get an unvalidated entry: resolve it again.
        if entry.dnssec == Validation::Unchecked && Mode::of(&self.cfg, buf[3], &meta).validate {
            return None;
        }
        if freshness == Freshness::Prefetch && !entry.prefetching.swap(true, Ordering::Relaxed) {
            match (
                upstream(&buf[..len]),
                Arc::clone(&self.prefetch_slots).try_acquire_owned(),
            ) {
                (Some(route), Ok(permit)) => self.prefetch(Arc::clone(&entry), route, permit),
                _ => entry.prefetching.store(false, Ordering::Relaxed),
            }
        }
        Some(entry.write(buf, &meta, limit(&meta, transport), false))
    }

    fn prefetch(
        self: &Arc<Self>,
        entry: Arc<Entry>,
        upstream: Upstream,
        permit: OwnedSemaphorePermit,
    ) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            // The refresh keeps the entry validated if it was.
            let mode = Mode {
                validate: entry.dnssec != Validation::Unchecked,
                cd: false,
                private: false,
            };
            let refreshed = match name_from_wire(&entry.qname) {
                Ok(name) => tokio::time::timeout(
                    RESOLVE_DEADLINE,
                    this.lookup(&name, RecordType::from(entry.qtype), &upstream, mode),
                )
                .await
                .is_ok_and(|r| r.is_ok()),
                Err(_) => false,
            };
            if !refreshed {
                entry.prefetching.store(false, Ordering::Relaxed); // let a later hit retry
            }
            drop(permit);
        });
    }

    /// Slow path: resolves the client query (`query` = raw bytes) and returns the response bytes.
    /// On upstream failure serves a stale entry (RFC 8767) or SERVFAIL.
    pub async fn resolve(
        self: &Arc<Self>,
        query: &[u8],
        transport: Transport,
        upstream: &Upstream,
    ) -> Option<Vec<u8>> {
        self.resolve_scoped(query, transport, upstream, false).await
    }

    /// [`Self::resolve`] for a forward/stub zone of a non-default view (docs/14 §1): `private` answers
    /// bypass the shared cache, so one view never sees another view's (or the public) data.
    pub async fn resolve_scoped(
        self: &Arc<Self>,
        query: &[u8],
        transport: Transport,
        upstream: &Upstream,
        private: bool,
    ) -> Option<Vec<u8>> {
        let parsed = wire::parse_query(query).ok()?;
        let meta = parsed.meta();
        let (qname_wire, qtype) = (parsed.qname.to_vec(), parsed.qtype);
        let flags = query[3];
        let mode = Mode {
            private,
            ..Mode::of(&self.cfg, flags, &meta)
        };
        let mut buf = vec![0u8; limit(&meta, transport).max(query.len())];
        buf[..query.len()].copy_from_slice(query);

        // Bogus answers are cached only where validation applies to everyone (CD=0, shared cache).
        let bogus_key = (mode.validate && !private)
            .then(|| (Box::<[u8]>::from(qname_wire.to_ascii_lowercase()), qtype));
        let mut bogus = bogus_key
            .as_ref()
            .is_some_and(|k| self.bogus.contains_key(k));
        let entry = match name_from_wire(&qname_wire) {
            Ok(_) if bogus => None,
            Ok(name) => match tokio::time::timeout(
                RESOLVE_DEADLINE,
                self.lookup(&name, RecordType::from(qtype), upstream, mode),
            )
            .await
            .unwrap_or(Err(ResolveError::Deadline))
            {
                Ok(entry) => Some((entry, false)),
                Err(ResolveError::Bogus(why)) => {
                    tracing::debug!(qname = %name, reason = why, "DNSSEC bogus");
                    bogus = true;
                    if let Some(key) = bogus_key {
                        self.bogus.insert(key, ());
                    }
                    None
                }
                Err(e) => {
                    tracing::debug!(qname = %name, error = %e, "resolution failed");
                    self.cache
                        .get(&qname_wire, qtype)
                        .filter(|_| !private)
                        .map(|stale| (stale, true))
                }
            },
            Err(_) => None,
        };
        let len = if let Some((entry, stale)) = entry {
            entry.write(&mut buf, &meta, limit(&meta, transport), stale)
        } else {
            let mut w = wire::ResponseWriter::new(&mut buf, &meta, usize::MAX);
            w.set_recursion_available(true);
            w.set_rcode(wire::rcode::SERVFAIL);
            let len = w.finish();
            cache::set_dnssec_bits(&mut buf, len, flags, &meta, false);
            len
        };
        buf.truncate(len);
        if bogus && meta.edns.is_some() {
            push_ede(&mut buf, EDE_DNSSEC_BOGUS);
        }
        Some(buf)
    }

    /// Filter rewrite (Safe Search, docs/10 §1.5): answers `qname CNAME target` followed by the
    /// target's records, resolved through the cache or full recursion.
    pub async fn resolve_rewrite(
        self: &Arc<Self>,
        query: &[u8],
        transport: Transport,
        target: &[u8],
        ttl: u32,
    ) -> Option<Vec<u8>> {
        let parsed = wire::parse_query(query).ok()?;
        let (meta, qtype) = (parsed.meta(), parsed.qtype);
        let fresh = self
            .cache
            .get(target, qtype)
            .filter(|e| e.freshness() != Freshness::Stale);
        let entry = match fresh {
            Some(entry) => Some(entry),
            None => match name_from_wire(target) {
                Ok(name) => tokio::time::timeout(
                    RESOLVE_DEADLINE,
                    self.lookup(
                        &name,
                        RecordType::from(qtype),
                        &Upstream::Recursion,
                        Mode::default(),
                    ),
                )
                .await
                .ok()
                .and_then(Result::ok),
                Err(_) => None,
            },
        };
        let mut buf = vec![0u8; limit(&meta, transport).max(query.len())];
        buf[..query.len()].copy_from_slice(query);
        let mut w = wire::ResponseWriter::new(&mut buf, &meta, limit(&meta, transport));
        w.set_recursion_available(true);
        w.push(Section::Answer, Owner::Question(0), TYPE_CNAME, ttl, target);
        match &entry {
            Some(entry) => {
                w.set_rcode(entry.rcode);
                // The synthesized CNAME is unsigned: DNSSEC records of the target would mislead.
                for r in entry.answer.iter().filter(|r| !cache::is_dnssec(r.rtype)) {
                    w.push(
                        Section::Answer,
                        Owner::Wire(&r.owner),
                        r.rtype,
                        r.ttl.min(entry.ttl),
                        &r.rdata,
                    );
                }
            }
            None => w.set_rcode(wire::rcode::SERVFAIL),
        }
        let len = w.finish();
        buf.truncate(len);
        Some(buf)
    }

    /// ALIAS flattening (docs/14 §3): the A/AAAA of the target answered under the question's own
    /// name, authoritative, with the smallest TTL (the ALIAS TTL included). Target NXDOMAIN/NODATA →
    /// NODATA with the owner zone's SOA; failure → SERVFAIL, remembered briefly per target.
    pub async fn resolve_alias(
        self: &Arc<Self>,
        query: &[u8],
        transport: Transport,
        alias: &magic_dns_core::resolve::Alias,
    ) -> Option<Vec<u8>> {
        let parsed = wire::parse_query(query).ok()?;
        let (meta, qtype) = (parsed.meta(), parsed.qtype);
        let target = alias.target.as_slice();
        let cached = self.cache.get(target, qtype);
        let fresh = cached.clone().filter(|e| e.freshness() != Freshness::Stale);
        let failure_key = (Box::<[u8]>::from(target.to_ascii_lowercase()), qtype);
        let entry = match fresh {
            Some(entry) => Some(entry),
            // Failed a moment ago: no new fetch (any client can trigger these).
            None if self.alias_failures.contains_key(&failure_key) => cached,
            None => match name_from_wire(target) {
                Ok(name) => {
                    let resolved = tokio::time::timeout(
                        RESOLVE_DEADLINE,
                        self.lookup(
                            &name,
                            RecordType::from(qtype),
                            &Upstream::Recursion,
                            Mode::default(),
                        ),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok);
                    if resolved.is_none() {
                        self.alias_failures.insert(failure_key, ());
                    }
                    // Upstream down: the expired answer beats SERVFAIL (RFC 8767), as in `resolve`.
                    resolved.or(cached)
                }
                Err(_) => None,
            },
        };
        let mut buf = vec![0u8; limit(&meta, transport).max(query.len())];
        buf[..query.len()].copy_from_slice(query);
        let mut w = wire::ResponseWriter::new(&mut buf, &meta, limit(&meta, transport));
        if let Some(entry) = &entry {
            alias.write(
                &mut w,
                qtype,
                entry
                    .answer
                    .iter()
                    .filter(|r| r.rtype == qtype)
                    .map(|r| (r.ttl.min(entry.ttl), &*r.rdata)),
            );
        } else {
            w.set_authoritative(true);
            w.set_rcode(wire::rcode::SERVFAIL);
        }
        let len = w.finish();
        buf.truncate(len);
        Some(buf)
    }

    /// Resolves (name, type) through the right upstream, validates it when asked and caches it.
    async fn lookup(
        &self,
        name: &Name,
        qtype: RecordType,
        upstream: &Upstream,
        mode: Mode,
    ) -> Result<Arc<Entry>, ResolveError> {
        let message = self
            .fetch(name, qtype, upstream, mode.cd || mode.validate)
            .await?;
        let mut entry = entry_from_message(name, qtype, &message);
        if mode.validate {
            match self.validate(name, qtype, &message, upstream).await? {
                Some(left) => {
                    entry.dnssec = Validation::Secure;
                    entry.ttl = entry.ttl.min(left); // RFC 4035 §5.3.3
                }
                None => entry.dnssec = Validation::Insecure,
            }
        }
        if qtype == RecordType::AAAA && self.cfg.dns64_prefix.is_some() {
            self.dns64(name, upstream, &mut entry).await;
        }
        if mode.cd || mode.private {
            return Ok(Arc::new(entry));
        }
        Ok(self.cache.insert(entry))
    }

    /// `cd`: ask forwarders not to validate (we do it, or the client asked for raw data).
    async fn fetch(
        &self,
        name: &Name,
        qtype: RecordType,
        upstream: &Upstream,
        cd: bool,
    ) -> Result<Message, ResolveError> {
        let mut budget = QUERY_BUDGET;
        match upstream {
            Upstream::Forward(targets) => self.forward(targets, name, qtype, cd).await,
            Upstream::Stub { apex, servers } => {
                // Keep the port: stub masters may listen on a non-standard one (docs/09).
                let servers: Vec<SocketAddr> = servers
                    .iter()
                    .filter_map(|t| {
                        if let Ok(Target::Udp(a) | Target::Tcp(a)) = Target::parse(t) {
                            Some(a)
                        } else {
                            tracing::warn!(target = %t, "unusable stub master ignored");
                            None
                        }
                    })
                    .collect();
                // Never fall back to the Internet for an internal zone.
                if servers.is_empty() {
                    return Err(ResolveError::Unreachable);
                }
                let apex = name_from_wire(apex)?;
                Box::pin(self.iterate(name, qtype, Some((apex, servers)), 0, &mut budget)).await
            }
            Upstream::Recursion if !self.cfg.forwarders.is_empty() => {
                self.forward(&self.cfg.forwarders, name, qtype, cd).await
            }
            Upstream::Recursion => Box::pin(self.iterate(name, qtype, None, 0, &mut budget)).await,
        }
    }

    async fn forward(
        &self,
        targets: &[String],
        name: &Name,
        qtype: RecordType,
        cd: bool,
    ) -> Result<Message, ResolveError> {
        let query = build_query(name, qtype, true, self.cfg.dnssec_validation, cd)?;
        for spec in targets {
            let Ok(target) = Target::parse(spec) else {
                tracing::warn!(upstream = %spec, "unusable forwarder ignored");
                continue;
            };
            match exchange(&target, &query, self.cfg.query_timeout).await {
                Ok(bytes) => match Message::from_vec(&bytes) {
                    Ok(m)
                        if !matches!(
                            m.metadata.response_code,
                            ResponseCode::ServFail | ResponseCode::Refused
                        ) =>
                    {
                        return Ok(m);
                    }
                    _ => {}
                },
                Err(e) => tracing::debug!(upstream = %spec, error = %e, "forwarder failed"),
            }
        }
        Err(ResolveError::Unreachable)
    }

    async fn query_servers(
        &self,
        servers: &[SocketAddr],
        name: &Name,
        qtype: RecordType,
        budget: &mut u32,
    ) -> Result<Message, ResolveError> {
        let query = build_query(name, qtype, false, self.cfg.dnssec_validation, false)?;
        // IPv4 first: hosts without IPv6 connectivity would otherwise wait for timeouts.
        let mut ordered: Vec<&SocketAddr> = servers
            .iter()
            .filter(|a| a.is_ipv4())
            .chain(servers.iter().filter(|a| a.is_ipv6()))
            .collect();
        ordered.truncate(6);
        for addr in ordered {
            if *budget == 0 {
                return Err(ResolveError::Budget);
            }
            *budget -= 1;
            let target = Target::Udp(*addr);
            if let Ok(bytes) = exchange(&target, &query, self.cfg.query_timeout).await {
                if let Ok(m) = Message::from_vec(&bytes) {
                    if !matches!(
                        m.metadata.response_code,
                        ResponseCode::ServFail | ResponseCode::Refused
                    ) {
                        return Ok(m);
                    }
                }
            }
        }
        Err(ResolveError::Unreachable)
    }

    /// Iterative resolution with QNAME minimization (RFC 9156) and CNAME chasing.
    async fn iterate(
        &self,
        qname: &Name,
        qtype: RecordType,
        start: Option<(Name, Vec<SocketAddr>)>,
        depth: u8,
        budget: &mut u32,
    ) -> Result<Message, ResolveError> {
        let qname = qname.to_lowercase();
        let (mut zone, mut servers) = match start {
            Some((apex, servers)) if !servers.is_empty() => (apex.to_lowercase(), servers),
            // DS lives on the parent side of the cut (RFC 4035 §4.2).
            _ if qtype == RecordType::DS && !qname.is_root() => {
                self.closest_delegation(&qname.base_name())
            }
            _ => self.closest_delegation(&qname),
        };
        let total = usize::from(qname.num_labels());
        let mut next = (usize::from(zone.num_labels()) + 1).min(total);
        loop {
            let full = next >= total;
            let (qn, qt) = if full {
                (qname.clone(), qtype)
            } else {
                (qname.trim_to(next), RecordType::A)
            };
            let response = self.query_servers(&servers, &qn, qt, budget).await?;

            if let Some((cut, ns_names, ttl)) = referral(&response, &zone, &qname) {
                if qtype == RecordType::DS && cut == qname {
                    return Ok(response); // the parent's referral carries the DS (or its denial)
                }
                let mut addrs = glue(&response, &ns_names);
                if addrs.is_empty() {
                    for ns in ns_names.iter().take(3) {
                        if depth >= 6 {
                            break;
                        }
                        if let Ok(m) =
                            Box::pin(self.iterate(ns, RecordType::A, None, depth + 1, budget)).await
                        {
                            addrs.extend(m.answers.iter().filter_map(|r| match &r.data {
                                RData::A(a) => Some(IpAddr::V4(a.0)),
                                _ => None,
                            }));
                        }
                    }
                }
                if addrs.is_empty() {
                    return Err(ResolveError::Unreachable);
                }
                if ttl > 0 {
                    self.delegations
                        .insert(cut.to_ascii(), Arc::new(addrs.clone()));
                }
                next = (usize::from(cut.num_labels()) + 1).min(total);
                zone = cut;
                servers = self.at_port(&addrs);
                continue;
            }
            if !full {
                // RFC 8020: NXDOMAIN at an ancestor means the full name does not exist either.
                if response.metadata.response_code == ResponseCode::NXDomain {
                    return Ok(response);
                }
                next += 1;
                continue;
            }
            return self.chase_cname(response, qtype, depth, budget).await;
        }
    }

    async fn chase_cname(
        &self,
        mut response: Message,
        qtype: RecordType,
        depth: u8,
        budget: &mut u32,
    ) -> Result<Message, ResolveError> {
        if qtype == RecordType::CNAME || response.answers.iter().any(|r| r.record_type() == qtype) {
            return Ok(response);
        }
        let Some(target) = response.answers.iter().rev().find_map(|r| match &r.data {
            RData::CNAME(c) => Some(c.0.clone()),
            _ => None,
        }) else {
            return Ok(response);
        };
        if depth >= MAX_CNAME_CHAIN {
            return Ok(response);
        }
        let tail = Box::pin(self.iterate(&target, qtype, None, depth + 1, budget)).await?;
        response.answers.extend(tail.answers);
        response.metadata.response_code = tail.metadata.response_code;
        response.authorities = tail.authorities;
        Ok(response)
    }

    fn at_port(&self, addrs: &[IpAddr]) -> Vec<SocketAddr> {
        addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.cfg.iterative_port))
            .collect()
    }

    fn closest_delegation(&self, qname: &Name) -> (Name, Vec<SocketAddr>) {
        for labels in (1..=qname.num_labels()).rev() {
            let zone = qname.trim_to(usize::from(labels));
            if let Some(servers) = self.delegations.get(&zone.to_ascii()) {
                return (zone, self.at_port(&servers));
            }
        }
        (Name::root(), self.at_port(&self.cfg.root_hints))
    }

    /// RFC 6147: AAAA query with no AAAA answer → synthesize from A records with the /96 prefix.
    async fn dns64(&self, name: &Name, upstream: &Upstream, entry: &mut Entry) {
        let Some(prefix) = self.cfg.dns64_prefix else {
            return;
        };
        if entry.rcode != 0 || entry.answer.iter().any(|r| r.rtype == TYPE_AAAA) {
            return;
        }
        let Ok(message) = self.fetch(name, RecordType::A, upstream, false).await else {
            return;
        };
        let base = u128::from(prefix) & !0xFFFF_FFFF;
        let synthesized: Vec<Rec> = message
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(Rec {
                    owner: wire_name(&r.name),
                    rtype: TYPE_AAAA,
                    ttl: r.ttl.min(MAX_TTL),
                    rdata: (base | u128::from(u32::from(a.0))).to_be_bytes().into(),
                }),
                RData::CNAME(_) => Some(Rec {
                    owner: wire_name(&r.name),
                    rtype: TYPE_CNAME,
                    ttl: r.ttl.min(MAX_TTL),
                    rdata: wire_rdata(&r.data)?,
                }),
                _ => None,
            })
            .collect();
        if synthesized.iter().any(|r| r.rtype == TYPE_AAAA) {
            entry.ttl = synthesized.iter().map(|r| r.ttl).min().unwrap_or(0);
            entry.answer = synthesized;
            entry.authority.clear();
            if entry.dnssec == Validation::Secure {
                entry.dnssec = Validation::Insecure; // synthesized data is unsigned (RFC 6147 §5.5)
            }
        }
    }
}

/// NS referral toward `qname` below `zone`: (cut, NS names, TTL).
fn referral(m: &Message, zone: &Name, qname: &Name) -> Option<(Name, Vec<Name>, u32)> {
    if !m.answers.is_empty() || m.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    let ns: Vec<&Record> = m
        .authorities
        .iter()
        .filter(|r| r.record_type() == RecordType::NS)
        .collect();
    let cut = ns.first()?.name.to_lowercase();
    if cut.num_labels() <= zone.num_labels() || !cut.zone_of(qname) || !zone.zone_of(&cut) {
        return None;
    }
    let names = ns
        .iter()
        .filter_map(|r| match &r.data {
            RData::NS(n) => Some(n.0.to_lowercase()),
            _ => None,
        })
        .collect();
    Some((cut, names, ns.iter().map(|r| r.ttl).min().unwrap_or(0)))
}

fn glue(m: &Message, ns: &[Name]) -> Vec<IpAddr> {
    m.additionals
        .iter()
        .filter(|r| ns.iter().any(|n| n == &r.name.to_lowercase()))
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

fn build_query(
    name: &Name,
    qtype: RecordType,
    rd: bool,
    dnssec_ok: bool,
    cd: bool,
) -> Result<Vec<u8>, ResolveError> {
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| ResolveError::Malformed(e.to_string()))?;
    let mut msg = Message::new(u16::from_be_bytes(id), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = rd;
    msg.metadata.checking_disabled = cd;
    msg.add_query(Query::query(name.clone(), qtype));
    let mut edns = Edns::new();
    edns.set_max_payload(wire::EDNS_UDP);
    edns.set_dnssec_ok(dnssec_ok);
    msg.set_edns(edns);
    msg.to_vec()
        .map_err(|e| ResolveError::Malformed(e.to_string()))
}

fn name_from_wire(wire: &[u8]) -> Result<Name, ResolveError> {
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
    Name::read(&mut BinDecoder::new(wire)).map_err(|e| ResolveError::Malformed(e.to_string()))
}

fn wire_name(name: &Name) -> Box<[u8]> {
    let mut buf = Vec::with_capacity(64);
    let mut e = BinEncoder::new(&mut buf);
    e.set_name_encoding(NameEncoding::UncompressedLowercase);
    let _ = name.emit(&mut e);
    buf.into()
}

fn wire_rdata(data: &RData) -> Option<Box<[u8]>> {
    let mut buf = Vec::with_capacity(64);
    let mut e = BinEncoder::new(&mut buf);
    e.set_name_encoding(NameEncoding::Uncompressed);
    data.emit(&mut e).ok()?;
    Some(buf.into())
}

fn to_recs(records: &[Record], keep: impl Fn(&Record) -> bool) -> Vec<Rec> {
    records
        .iter()
        .filter(|r| keep(r))
        .filter_map(|r| {
            Some(Rec {
                owner: wire_name(&r.name),
                rtype: r.record_type().into(),
                ttl: r.ttl.min(MAX_TTL),
                rdata: wire_rdata(&r.data)?,
            })
        })
        .collect()
}

/// Builds a cache entry from an upstream response: answers (positive) or the SOA (negative, RFC 2308).
fn entry_from_message(name: &Name, qtype: RecordType, m: &Message) -> Entry {
    let rcode = u8::try_from(u16::from(m.metadata.response_code) & 0x0F).unwrap_or(2);
    let answer = to_recs(&m.answers, |_| true);
    // Negative: SOA; always: NSEC/NSEC3 (denial or wildcard proof); with the RRSIGs over them.
    let negative = answer.is_empty();
    let mut authority = to_recs(&m.authorities, |r| {
        let rtype = match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => s.input().type_covered,
            _ => r.record_type(),
        };
        matches!(rtype, RecordType::NSEC | RecordType::NSEC3)
            || (negative && rtype == RecordType::SOA)
    });
    let ttl = if answer.is_empty() {
        m.authorities
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            })
            .unwrap_or(0)
    } else {
        answer.iter().map(|r| r.ttl).min().unwrap_or(0)
    };
    let ttl = if answer.is_empty() {
        ttl.min(MAX_NEGATIVE_TTL)
    } else {
        ttl.min(MAX_TTL)
    };
    // RFC 2308 §5: the SOA we hand out carries the negative TTL, so clients do not cache longer.
    for r in &mut authority {
        r.ttl = r.ttl.min(ttl);
    }
    Entry {
        qname: wire_name(name),
        qtype: qtype.into(),
        rcode,
        answer,
        authority,
        additional: Vec::new(),
        stored: Instant::now(),
        ttl,
        prefetching: AtomicBool::new(false),
        dnssec: Validation::Unchecked,
    }
}

/// Appends an Extended DNS Error (RFC 8914) to the empty OPT record that ends `buf`.
fn push_ede(buf: &mut Vec<u8>, info_code: u16) {
    let Some(rdlen) = buf.len().checked_sub(2) else {
        return;
    };
    buf[rdlen..].copy_from_slice(&6u16.to_be_bytes());
    buf.extend_from_slice(&[0, 15, 0, 2]); // OPTION-CODE 15, OPTION-LENGTH 2
    buf.extend_from_slice(&info_code.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failing ALIAS target is SERVFAIL and remembered: the next query does not fetch again.
    #[tokio::test]
    async fn alias_target_failures_are_negatively_cached() {
        let resolver = Resolver::new(Config {
            root_hints: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9))],
            iterative_port: 9,
            query_timeout: Duration::from_millis(50),
            ..Config::default()
        });
        let mut q = Message::new(1, MessageType::Query, OpCode::Query);
        q.add_query(Query::query(
            Name::from_ascii("cdn.corp.test.").expect("name"),
            RecordType::A,
        ));
        let query = q.to_vec().expect("encode");
        let alias = magic_dns_core::resolve::Alias {
            target: b"\x02lb\x07example\x00".to_vec(),
            ttl: 60,
            apex_offset: 4,
            soa: Vec::new(),
            negative_ttl: 60,
        };
        for _ in 0..2 {
            let started = Instant::now();
            let bytes = resolver
                .resolve_alias(&query, Transport::Udp, &alias)
                .await
                .expect("response");
            let m = Message::from_vec(&bytes).expect("decode");
            assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
            assert!(started.elapsed() < RESOLVE_DEADLINE);
        }
        assert!(
            resolver
                .alias_failures
                .contains_key(&(Box::from(&b"\x02lb\x07example\x00"[..]), 1))
        );
    }

    #[test]
    fn dns64_synthesis_bits() {
        let prefix: Ipv6Addr = "64:ff9b::".parse().expect("prefix");
        let base = u128::from(prefix) & !0xFFFF_FFFF;
        let v6 = Ipv6Addr::from(base | u128::from(u32::from(Ipv4Addr::new(192, 0, 2, 33))));
        assert_eq!(v6.to_string(), "64:ff9b::c000:221");
    }
}
