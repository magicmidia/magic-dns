//! Recursive resolver, conditional forwarder and L1 answer cache (Onda 5, docs/02 §5.2 steps 4 and 6).
//!
//! Hot path: [`Resolver::answer_from_cache`] writes a cached answer in place (no allocation).
//! Slow path: [`Resolver::resolve`] forwards (`forward` zones / global forwarders), queries a stub
//! zone's servers, or iterates from the root with QNAME minimization (RFC 9156). hickory-proto is used
//! only here, off the hot path (ADR-009).
//!
//! DNSSEC (docs/12 §3): upstream queries carry DO=1; a client query with DO=1 or AD=1 and CD=0 is
//! validated ([`dnssec`]): secure → AD=1, insecure → no AD, bogus → SERVFAIL + EDE 6.
//!
//! Settings that may change at run time (`[recursion]` reloaded or sent by the Control Plane) live in
//! a [`Policy`] swapped atomically with [`Resolver::set_policy`]; [`Config`] holds the start-only ones.

pub mod anchors;
pub mod cache;
pub mod dnssec;
pub mod upstream;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
use magic_dns_core::resolve::{Transport, Upstream};
use magic_dns_core::wire::{self, Owner, QueryMeta, Section};
use moka::sync::Cache;
use rustls::pki_types::CertificateDer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use cache::{AnswerCache, Entry, Freshness, Rec};
pub use dnssec::Validation;
pub use upstream::UpstreamHealth;
use upstream::{Pool, Target};

/// Header flag bits in byte 3 (RFC 4035 §3.2): Authentic Data, Checking Disabled.
const FLAG_CD: u8 = 0x10;
/// Extended DNS Errors (RFC 8914 §4).
pub const EDE_STALE: u16 = 3;
pub const EDE_DNSSEC_BOGUS: u16 = 6;
pub const EDE_DNSKEY_MISSING: u16 = 9;
pub const EDE_RRSIGS_MISSING: u16 = 10;
pub const EDE_NSEC_MISSING: u16 = 12;
pub const EDE_BLOCKED: u16 = 15;
pub const EDE_PROHIBITED: u16 = 18;
pub const EDE_NOT_AUTHORITATIVE: u16 = 20;
pub const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_CNAME: u16 = 5;
/// EDNS Client Subnet option (RFC 7871).
const OPT_ECS: u16 = 8;
/// Upper bound of upstream queries per client query (iteration + NS lookups + CNAME chasing).
const QUERY_BUDGET: u32 = 64;
const MAX_CNAME_CHAIN: u8 = 8;
/// TTL of a rebinding-protection NXDOMAIN.
const REBINDING_TTL: u32 = 30;
/// `address_family = "auto"`: reachability probe of each family (`. NS`, 1 s deadline).
const FAMILY_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const FAMILY_PROBE_EVERY: Duration = Duration::from_secs(300);

/// IANA root server addresses (IPv4).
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

/// IANA root server addresses (IPv6), a.root-servers.net … m.root-servers.net.
pub const ROOT_HINTS_V6: [Ipv6Addr; 13] = [
    Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30),
    Ipv6Addr::new(0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb),
    Ipv6Addr::new(0x2001, 0x500, 2, 0, 0, 0, 0, 0xc),
    Ipv6Addr::new(0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd),
    Ipv6Addr::new(0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe),
    Ipv6Addr::new(0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf),
    Ipv6Addr::new(0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d),
    Ipv6Addr::new(0x2001, 0x500, 1, 0, 0, 0, 0, 0x53),
    Ipv6Addr::new(0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53),
    Ipv6Addr::new(0x2001, 0x503, 0xc27, 0, 0, 0, 2, 0x30),
    Ipv6Addr::new(0x2001, 0x7fd, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0x500, 0x9f, 0, 0, 0, 0, 0x42),
    Ipv6Addr::new(0x2001, 0xdc3, 0, 0, 0, 0, 0, 0x35),
];

/// Built-in root hints: IPv4 and IPv6.
#[must_use]
pub fn default_root_hints() -> Vec<IpAddr> {
    ROOT_HINTS_V4
        .iter()
        .copied()
        .map(IpAddr::V4)
        .chain(ROOT_HINTS_V6.iter().copied().map(IpAddr::V6))
        .collect()
}

/// Start-only settings (a change needs a restart). `forwarders`, `dns64_prefix` and
/// `dnssec_validation` seed the initial [`Policy`].
#[derive(Debug, Clone)]
pub struct Config {
    /// When set, recursion is delegated to these upstreams instead of iterating from the root.
    pub forwarders: Vec<String>,
    pub root_hints: Vec<IpAddr>,
    /// Port used for iterative queries (53; tests use another).
    pub iterative_port: u16,
    pub cache_entries: u64,
    /// Approximate byte limit of the L1 cache (0 = entry count only).
    pub cache_max_bytes: u64,
    pub serve_stale: Duration,
    /// DNS64 /96 prefix (RFC 6147), e.g. `64:ff9b::`.
    pub dns64_prefix: Option<Ipv6Addr>,
    pub query_timeout: Duration,
    /// Validate DNSSEC for clients that ask (DO=1 or AD=1, CD=0). `[recursion] dnssec_validation`.
    pub dnssec_validation: bool,
    /// Root-zone trust anchors (DNSKEY RDATA); empty = every answer is insecure.
    pub trust_anchors: Vec<DNSKEY>,
    /// Trust anchors for encrypted upstreams besides the web PKI (internal CAs).
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Called once per DNSSEC-bogus answer (the daemon's `dnssec_bogus` counter).
    pub on_bogus: Option<fn()>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            forwarders: Vec::new(),
            root_hints: default_root_hints(),
            iterative_port: 53,
            cache_entries: 200_000,
            cache_max_bytes: 0,
            serve_stale: Duration::from_secs(86_400),
            dns64_prefix: None,
            query_timeout: Duration::from_millis(1500),
            dnssec_validation: true,
            trust_anchors: dnssec::root_anchors(),
            extra_roots: Vec::new(),
            on_bogus: None,
        }
    }
}

/// `[recursion] mode` (docs/16 A14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecursionMode {
    /// Iterate from the root; with forwarders configured it keeps the pre-0.13 behaviour
    /// (forward only), so existing configurations do not change.
    #[default]
    Recursive,
    /// Forward; iterate from the root when every forwarder fails.
    ForwardFirst,
    ForwardOnly,
}

/// `[recursion] address_family` (docs/16 A7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressFamily {
    /// Both, minus a family whose root servers did not answer the last probe.
    #[default]
    Auto,
    Ipv4,
    Ipv6,
}

/// One global forwarder (docs/09 formats) and its optional SPKI pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarder {
    pub target: String,
    /// base64(SHA-256(SPKI)); `None` = certificate and hostname only.
    pub spki_pin: Option<String>,
}

/// Settings applied without a restart (`[recursion]`/`[edns]` of the node runtime).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one switch per setting
pub struct Policy {
    pub mode: RecursionMode,
    pub forwarders: Vec<Forwarder>,
    /// Never use a cleartext forwarder nor fall back to iteration from an encrypted one.
    pub strict_tls: bool,
    pub cache_min_ttl: u32,
    pub cache_max_ttl: u32,
    /// Cap of negative-answer TTLs (RFC 2308: min(SOA MINIMUM, SOA TTL, this)).
    pub negative_ttl_max: u32,
    pub serve_stale: bool,
    pub prefetch: bool,
    /// Share of the TTL elapsed before a hit refreshes the entry (50–99).
    pub prefetch_percent: u8,
    pub dnssec_validation: bool,
    /// Names (and everything below) not validated (RFC 7646), presentation form.
    pub negative_trust_anchors: Vec<String>,
    pub qname_minimization: bool,
    /// DNS 0x20 on iterative queries.
    pub case_randomization: bool,
    /// Private/loopback/link-local A/AAAA from Internet recursion → NXDOMAIN + EDE 15.
    pub rebinding_protection: bool,
    pub address_family: AddressFamily,
    pub dns64_prefix: Option<Ipv6Addr>,
    /// Attach EDEs (RFC 8914) to recursive answers.
    pub extended_errors: bool,
    /// Send the client's /24 or /56 (RFC 7871) to forwarders; scoped answers stay out of the cache.
    pub client_subnet: bool,
    /// RFC 8198: NXDOMAIN/NODATA synthesized from validated NSEC records already cached.
    pub aggressive_nsec: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: RecursionMode::Recursive,
            forwarders: Vec::new(),
            strict_tls: false,
            cache_min_ttl: 0,
            cache_max_ttl: 86_400,
            negative_ttl_max: 3600,
            serve_stale: true,
            prefetch: true,
            prefetch_percent: 90,
            dnssec_validation: true,
            negative_trust_anchors: Vec::new(),
            qname_minimization: true,
            case_randomization: false,
            rebinding_protection: false,
            address_family: AddressFamily::Auto,
            dns64_prefix: None,
            extended_errors: true,
            client_subnet: false,
            aggressive_nsec: false,
        }
    }
}

/// A [`Policy`] with what the hot path needs precomputed.
#[derive(Debug)]
struct Active {
    policy: Policy,
    /// Negative trust anchors in lowercase wire form.
    ntas: Vec<Box<[u8]>>,
    /// `prefetch_percent` (0 = prefetch off).
    prefetch_percent: u8,
}

impl Active {
    fn new(policy: Policy) -> Self {
        let ntas = policy
            .negative_trust_anchors
            .iter()
            .filter_map(|n| Name::from_ascii(n.trim()).ok())
            .map(|n| wire_name(&n))
            .collect();
        let prefetch_percent = if policy.prefetch {
            policy.prefetch_percent.clamp(50, 99)
        } else {
            0
        };
        Self {
            policy,
            ntas,
            prefetch_percent,
        }
    }

    /// `qname` (wire) is a negative trust anchor or below one. No allocation.
    fn under_nta(&self, qname: &[u8]) -> bool {
        self.ntas.iter().any(|nta| is_subdomain(qname, nta))
    }
}

/// `name` equals `zone` or is below it (wire forms, case-insensitive, label-aligned).
fn is_subdomain(name: &[u8], zone: &[u8]) -> bool {
    let Some(start) = name.len().checked_sub(zone.len()) else {
        return false;
    };
    if !name[start..].eq_ignore_ascii_case(zone) {
        return false;
    }
    let mut pos = 0;
    while pos < start {
        pos += 1 + usize::from(name[pos]);
    }
    pos == start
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
    /// Client address, for EDNS Client Subnet when forwarding.
    client: Option<IpAddr>,
}

impl Mode {
    fn of(active: &Active, flags: u8, qname: &[u8]) -> Self {
        let cd = flags & FLAG_CD != 0;
        Self {
            validate: active.policy.dnssec_validation && !cd && !active.under_nta(qname),
            cd,
            private: false,
            client: None,
        }
    }
}

#[derive(Debug)]
pub struct Resolver {
    cfg: Config,
    policy: ArcSwap<Active>,
    pool: Pool,
    /// `address_family = auto`: families that answered the last probe (bit 0 IPv4, bit 1 IPv6).
    reachable: AtomicU8,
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
    /// EDNS Client Subnet answers with a scope (RFC 7871 §7.3): (qname, qtype, client /24 or /56),
    /// apart from the shared cache, so one subnet never gets another subnet's answer.
    ecs_cache: Cache<(Box<str>, u16, [u8; 8]), Arc<Entry>>,
    /// Signed zone (lowercase FQDN) → its validated NSEC records (RFC 8198, `aggressive_nsec`).
    nsec_cache: Cache<String, Arc<dnssec::ZoneNsecs>>,
    /// Root trust anchors under RFC 5011 tracking (from `Config::trust_anchors`).
    anchors: std::sync::Mutex<anchors::AnchorSet>,
}

/// Short negative caches (RFC 4035 §4.7 suggests a limited bogus cache): long enough to absorb a
/// flood of identical queries, short enough that a fixed zone recovers quickly.
const BOGUS_TTL: Duration = Duration::from_secs(30);
const ALIAS_FAILURE_TTL: Duration = Duration::from_secs(5);
/// Upper bound of a scoped ECS entry (its own TTL is checked on every hit).
const ECS_MAX_AGE: Duration = Duration::from_secs(3600);

/// Total time a client resolution may take (all upstream queries included). Past it the client gets
/// a stale answer or SERVFAIL, and its in-flight slot is released.
const RESOLVE_DEADLINE: Duration = Duration::from_secs(6);
const PREFETCH_SLOTS: usize = 256;

/// Response size limit for the client transport (same rule as the authoritative path).
fn limit(meta: &QueryMeta, transport: Transport) -> usize {
    match (transport, meta.edns) {
        (Transport::Tcp, _) => usize::from(u16::MAX),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size.min(wire::udp_payload())),
        (Transport::Udp, None) => wire::CLASSIC_UDP,
    }
}

impl Resolver {
    #[must_use]
    pub fn new(cfg: Config) -> Arc<Self> {
        let policy = Policy {
            forwarders: cfg
                .forwarders
                .iter()
                .map(|target| Forwarder {
                    target: target.clone(),
                    spki_pin: None,
                })
                .collect(),
            dns64_prefix: cfg.dns64_prefix,
            dnssec_validation: cfg.dnssec_validation,
            ..Policy::default()
        };
        Arc::new(Self {
            policy: ArcSwap::from_pointee(Active::new(policy)),
            pool: Pool::new(&cfg.extra_roots),
            reachable: AtomicU8::new(0b11),
            cache: AnswerCache::new(cfg.cache_entries, cfg.cache_max_bytes, cfg.serve_stale),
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
            ecs_cache: Cache::builder()
                .max_capacity(50_000)
                .time_to_live(ECS_MAX_AGE)
                .build(),
            nsec_cache: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(ECS_MAX_AGE)
                .build(),
            anchors: std::sync::Mutex::new(anchors::AnchorSet::from_keys(&cfg.trust_anchors)),
            cfg,
        })
    }

    #[must_use]
    pub fn cache(&self) -> &AnswerCache {
        &self.cache
    }

    /// Maximum entries of the L1 cache (`[recursion] cache_entries`).
    #[must_use]
    pub fn cache_capacity(&self) -> u64 {
        self.cfg.cache_entries
    }

    /// Entries currently in the L1 cache.
    #[must_use]
    pub fn cache_size(&self) -> u64 {
        self.cache.len()
    }

    /// Per-forwarder health: consecutive failures, last error and RTT (local alerts, docs/16 B1).
    #[must_use]
    pub fn upstream_health(&self) -> Vec<UpstreamHealth> {
        self.pool.health()
    }

    /// Encrypted upstream connections opened so far (pooling diagnostics).
    #[must_use]
    pub fn upstream_connects(&self) -> u64 {
        self.pool.connects()
    }

    /// Replaces the run-time settings (reload / Control Plane `NodeConfig`). Changing the global
    /// forwarders drops the DNSSEC trust learned through them.
    pub fn set_policy(&self, policy: Policy) {
        let previous = self.policy.load();
        if previous.policy == policy {
            return;
        }
        let forwarders_changed = previous.policy.forwarders != policy.forwarders;
        self.policy.store(Arc::new(Active::new(policy)));
        if forwarders_changed {
            self.trust_cache.invalidate_all();
        }
    }

    /// The settings in force.
    #[must_use]
    pub fn policy(&self) -> Policy {
        self.policy.load().policy.clone()
    }

    /// `address_family = auto`: probes IPv4 and IPv6 reachability of the root hints now and every
    /// 5 minutes (a family with no answer leaves the server ordering). Spawn once.
    pub async fn address_family_loop(self: Arc<Self>) {
        loop {
            if self.policy.load().policy.address_family == AddressFamily::Auto {
                self.probe_address_families().await;
            }
            tokio::time::sleep(FAMILY_PROBE_EVERY).await;
        }
    }

    /// One reachability probe (`. NS`, 1 s) per family; nothing reachable keeps both.
    pub async fn probe_address_families(&self) {
        let probe = |v6: bool| {
            let hints: Vec<SocketAddr> = self
                .cfg
                .root_hints
                .iter()
                .filter(|ip| ip.is_ipv6() == v6)
                .take(3)
                .map(|ip| SocketAddr::new(*ip, self.cfg.iterative_port))
                .collect();
            async move {
                let Ok(query) = build_query(&Name::root(), RecordType::NS, false, false, false)
                else {
                    return false;
                };
                for addr in hints {
                    let target = Target::Udp(addr);
                    if self
                        .pool
                        .exchange(&target, None, &query, FAMILY_PROBE_TIMEOUT, false)
                        .await
                        .is_ok()
                    {
                        return true;
                    }
                }
                false
            }
        };
        let (v4, v6) = tokio::join!(probe(false), probe(true));
        let bits = u8::from(v4) | (u8::from(v6) << 1);
        self.reachable
            .store(if bits == 0 { 0b11 } else { bits }, Ordering::Relaxed);
        tracing::debug!(ipv4 = v4, ipv6 = v6, "address family probe");
    }

    /// (IPv4 allowed, IPv6 allowed) for upstream queries.
    fn families(&self, policy: &Policy) -> (bool, bool) {
        match policy.address_family {
            AddressFamily::Ipv4 => (true, false),
            AddressFamily::Ipv6 => (false, true),
            AddressFamily::Auto => {
                let bits = self.reachable.load(Ordering::Relaxed);
                (bits & 1 != 0, bits & 2 != 0)
            }
        }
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
        let active = self.policy.load();
        let freshness = entry.freshness_at(active.prefetch_percent);
        if freshness == Freshness::Stale {
            return None;
        }
        let meta = query.meta();
        // A client that wants validation must not get an unvalidated entry: resolve it again.
        if entry.dnssec == Validation::Unchecked && Mode::of(&active, buf[3], query.qname).validate
        {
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
                ..Mode::default()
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
        self.resolve_for(query, transport, upstream, false, None)
            .await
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
        self.resolve_for(query, transport, upstream, private, None)
            .await
    }

    /// [`Self::resolve_scoped`] knowing the client address (EDNS Client Subnet when forwarding).
    pub async fn resolve_for(
        self: &Arc<Self>,
        query: &[u8],
        transport: Transport,
        upstream: &Upstream,
        private: bool,
        client: Option<IpAddr>,
    ) -> Option<Vec<u8>> {
        let parsed = wire::parse_query(query).ok()?;
        let meta = parsed.meta();
        let (qname_wire, qtype) = (parsed.qname.to_vec(), parsed.qtype);
        let flags = query[3];
        let active = self.policy.load_full();
        let mode = Mode {
            private,
            client,
            ..Mode::of(&active, flags, &qname_wire)
        };
        let mut buf = vec![0u8; limit(&meta, transport).max(query.len())];
        buf[..query.len()].copy_from_slice(query);

        // Bogus answers are cached only where validation applies to everyone (CD=0, shared cache).
        let bogus_key = (mode.validate && !private)
            .then(|| (Box::<[u8]>::from(qname_wire.to_ascii_lowercase()), qtype));
        let mut bogus = bogus_key
            .as_ref()
            .is_some_and(|k| self.bogus.contains_key(k));
        // EDE of a failed resolution (RFC 8914), from what the lookup reported.
        let mut failure = bogus.then_some(EDE_DNSSEC_BOGUS);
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
                    failure = Some(bogus_ede(why));
                    if let Some(key) = bogus_key {
                        self.bogus.insert(key, ());
                    }
                    None
                }
                Err(e) => {
                    tracing::debug!(qname = %name, error = %e, "resolution failed");
                    if matches!(e, ResolveError::Unreachable | ResolveError::Deadline) {
                        failure = Some(EDE_NO_REACHABLE_AUTHORITY);
                    }
                    self.cache
                        .get(&qname_wire, qtype)
                        .filter(|_| !private && active.policy.serve_stale)
                        .map(|stale| (stale, true))
                }
            },
            Err(_) => None,
        };
        let mut stale = false;
        let len = if let Some((entry, is_stale)) = entry {
            stale = is_stale;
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
        if let (true, Some(hook)) = (bogus, self.cfg.on_bogus) {
            hook();
        }
        if meta.edns.is_some() && active.policy.extended_errors {
            if stale {
                push_ede(&mut buf, EDE_STALE);
            } else if let Some(code) = failure {
                push_ede(&mut buf, code);
            }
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
        let active = self.policy.load_full();
        let policy = &active.policy;
        // Scoped ECS answers for this client's subnet (only forwarding sends ECS).
        let ecs_key = mode
            .client
            .filter(|_| policy.client_subnet && !mode.cd && !mode.private)
            .map(|ip| {
                (
                    Box::from(name.to_lowercase().to_ascii()),
                    u16::from(qtype),
                    ecs_block(ip),
                )
            });
        if let Some(entry) = ecs_key.as_ref().and_then(|k| self.ecs_cache.get(k)) {
            if !matches!(entry.freshness_at(0), cache::Freshness::Stale) {
                return Ok(entry);
            }
        }
        // RFC 8198: a name inside a span a validated NSEC already denies needs no query.
        if mode.validate && policy.aggressive_nsec && matches!(upstream, Upstream::Recursion) {
            if let Some(m) = self.synthesize_denial(name, qtype) {
                let mut entry = entry_from_message(name, qtype, &m, policy);
                entry.dnssec = Validation::Secure;
                return Ok(if mode.private {
                    Arc::new(entry)
                } else {
                    self.cache.insert(entry)
                });
            }
        }
        let (message, scoped) = self
            .fetch_with(name, qtype, upstream, mode.cd || mode.validate, mode.client)
            .await?;
        let mut entry = entry_from_message(name, qtype, &message, policy);
        if mode.validate {
            match self.validate(name, qtype, &message, upstream).await? {
                Some(left) => {
                    entry.dnssec = Validation::Secure;
                    entry.ttl = entry.ttl.min(left); // RFC 4035 §5.3.3
                }
                None => entry.dnssec = Validation::Insecure,
            }
        }
        if qtype == RecordType::AAAA && policy.dns64_prefix.is_some() {
            self.dns64(name, upstream, &mut entry, policy).await;
        }
        // Names outside local/forward zones must not point into private networks (DNS rebinding).
        if policy.rebinding_protection
            && matches!(upstream, Upstream::Recursion)
            && entry.answer.iter().any(rebinding_target)
        {
            tracing::debug!(qname = %name, "rebinding protection: private address dropped");
            block_rebinding(&mut entry, policy.extended_errors);
        }
        if mode.cd || mode.private || scoped {
            let entry = Arc::new(entry);
            if let (true, Some(key)) = (scoped, ecs_key) {
                self.ecs_cache.insert(key, Arc::clone(&entry));
            }
            return Ok(entry);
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
        self.fetch_with(name, qtype, upstream, cd, None)
            .await
            .map(|(m, _)| m)
    }

    /// [`Self::fetch`] plus EDNS Client Subnet; `true` = the answer is scoped to the client subnet.
    async fn fetch_with(
        &self,
        name: &Name,
        qtype: RecordType,
        upstream: &Upstream,
        cd: bool,
        client: Option<IpAddr>,
    ) -> Result<(Message, bool), ResolveError> {
        let mut budget = QUERY_BUDGET;
        let active = self.policy.load_full();
        let policy = &active.policy;
        let unscoped = |m: Message| (m, false);
        match upstream {
            Upstream::Forward(targets) => {
                let targets: Vec<(&str, Option<&str>)> =
                    targets.iter().map(|t| (t.as_str(), None)).collect();
                self.forward(&targets, name, qtype, cd, client).await
            }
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
                Box::pin(self.iterate(name, qtype, Some((apex, servers)), 0, &mut budget))
                    .await
                    .map(unscoped)
            }
            Upstream::Recursion if !policy.forwarders.is_empty() => {
                let targets: Vec<(&str, Option<&str>)> = policy
                    .forwarders
                    .iter()
                    .map(|f| (f.target.as_str(), f.spki_pin.as_deref()))
                    .collect();
                let forwarded = self.forward(&targets, name, qtype, cd, client).await;
                match forwarded {
                    // forward_first: iterate when every forwarder failed (never under strict_tls).
                    Err(e) if policy.mode == RecursionMode::ForwardFirst && !policy.strict_tls => {
                        tracing::debug!(error = %e, "forwarders failed: iterating");
                        Box::pin(self.iterate(name, qtype, None, 0, &mut budget))
                            .await
                            .map(unscoped)
                    }
                    other => other,
                }
            }
            Upstream::Recursion => Box::pin(self.iterate(name, qtype, None, 0, &mut budget))
                .await
                .map(unscoped),
        }
    }

    async fn forward(
        &self,
        targets: &[(&str, Option<&str>)],
        name: &Name,
        qtype: RecordType,
        cd: bool,
        client: Option<IpAddr>,
    ) -> Result<(Message, bool), ResolveError> {
        let active = self.policy.load_full();
        let policy = &active.policy;
        let mut query = build_query(name, qtype, true, policy.dnssec_validation, cd)?;
        let ecs = client.filter(|_| policy.client_subnet);
        if let Some(ip) = ecs {
            push_ecs(&mut query, ip);
        }
        for &(spec, pin) in targets {
            let Ok(target) = Target::parse(spec) else {
                tracing::warn!(upstream = %spec, "unusable forwarder ignored");
                continue;
            };
            if policy.strict_tls && !target.is_encrypted() {
                continue;
            }
            let started = Instant::now();
            let outcome = match self
                .pool
                .exchange(&target, pin, &query, self.cfg.query_timeout, false)
                .await
            {
                Ok(bytes) => match Message::from_vec(&bytes) {
                    Ok(m)
                        if !matches!(
                            m.metadata.response_code,
                            ResponseCode::ServFail | ResponseCode::Refused
                        ) =>
                    {
                        self.pool.record(spec, Ok(started.elapsed()));
                        let scoped = ecs.is_some() && ecs_scope(&bytes) > 0;
                        return Ok((m, scoped));
                    }
                    Ok(m) => format!("rcode {}", m.metadata.response_code),
                    Err(e) => e.to_string(),
                },
                Err(e) => e.to_string(),
            };
            tracing::debug!(upstream = %spec, error = %outcome, "forwarder failed");
            self.pool.record(spec, Err(outcome));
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
        let active = self.policy.load_full();
        let policy = &active.policy;
        let (v4, v6) = self.families(policy);
        // IPv4 first: hosts without IPv6 connectivity would otherwise wait for timeouts.
        let mut ordered: Vec<&SocketAddr> = servers
            .iter()
            .filter(|a| v4 && a.is_ipv4())
            .chain(servers.iter().filter(|a| v6 && a.is_ipv6()))
            .collect();
        ordered.truncate(6);
        let exact_case = policy.case_randomization;
        let qname = if exact_case {
            randomize_case(name)
        } else {
            name.clone()
        };
        let query = build_query(&qname, qtype, false, policy.dnssec_validation, false)?;
        for addr in ordered {
            if *budget == 0 {
                return Err(ResolveError::Budget);
            }
            *budget -= 1;
            let target = Target::Udp(*addr);
            if let Ok(bytes) = self
                .pool
                .exchange(&target, None, &query, self.cfg.query_timeout, exact_case)
                .await
            {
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
        let active = self.policy.load_full();
        let policy = &active.policy;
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
        let first_step = |zone: &Name| {
            if policy.qname_minimization {
                (usize::from(zone.num_labels()) + 1).min(total)
            } else {
                total
            }
        };
        let mut next = first_step(&zone);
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
                    addrs = self.ns_addresses(&ns_names, depth, budget, policy).await;
                }
                if addrs.is_empty() {
                    return Err(ResolveError::Unreachable);
                }
                if ttl > 0 {
                    self.delegations
                        .insert(cut.to_ascii(), Arc::new(addrs.clone()));
                }
                next = first_step(&cut);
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

    /// Addresses of glueless name servers: A (IPv4 allowed), and AAAA when IPv6 is allowed and no
    /// IPv4 address was found (always, in IPv6-only mode).
    async fn ns_addresses(
        &self,
        ns_names: &[Name],
        depth: u8,
        budget: &mut u32,
        policy: &Policy,
    ) -> Vec<IpAddr> {
        let (v4, v6) = self.families(policy);
        let mut addrs = Vec::new();
        for ns in ns_names.iter().take(3) {
            if depth >= 6 {
                break;
            }
            let found = addrs.len();
            for (allowed, rtype) in [(v4, RecordType::A), (v6, RecordType::AAAA)] {
                if !allowed || (rtype == RecordType::AAAA && addrs.len() > found) {
                    continue;
                }
                if let Ok(m) = Box::pin(self.iterate(ns, rtype, None, depth + 1, budget)).await {
                    addrs.extend(m.answers.iter().filter_map(|r| match &r.data {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                        _ => None,
                    }));
                }
            }
        }
        addrs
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
    async fn dns64(&self, name: &Name, upstream: &Upstream, entry: &mut Entry, policy: &Policy) {
        let Some(prefix) = policy.dns64_prefix else {
            return;
        };
        if entry.rcode != 0 || entry.answer.iter().any(|r| r.rtype == TYPE_AAAA) {
            return;
        }
        let Ok(message) = self.fetch(name, RecordType::A, upstream, false).await else {
            return;
        };
        let base = u128::from(prefix) & !0xFFFF_FFFF;
        let max = policy.cache_max_ttl;
        let synthesized: Vec<Rec> = message
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(Rec {
                    owner: wire_name(&r.name),
                    rtype: TYPE_AAAA,
                    ttl: r.ttl.min(max),
                    rdata: (base | u128::from(u32::from(a.0))).to_be_bytes().into(),
                }),
                RData::CNAME(_) => Some(Rec {
                    owner: wire_name(&r.name),
                    rtype: TYPE_CNAME,
                    ttl: r.ttl.min(max),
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

/// DNS 0x20 (draft-vixie-dnsext-dns0x20): random letter case, checked on the way back.
fn randomize_case(name: &Name) -> Name {
    let text = name.to_ascii();
    let mut bits = vec![0u8; text.len().div_ceil(8)];
    if getrandom::fill(&mut bits).is_err() {
        return name.clone();
    }
    let mixed: String = text
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if c.is_ascii_alphabetic() && bits[i / 8] >> (i % 8) & 1 == 1 {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect();
    Name::from_ascii(&mixed).unwrap_or_else(|_| name.clone())
}

/// Adds an EDNS Client Subnet option (RFC 7871 §6): /24 for IPv4, /56 for IPv6, scope 0.
fn push_ecs(query: &mut Vec<u8>, client: IpAddr) {
    let (family, prefix, octets): (u16, u8, Vec<u8>) = match client.to_canonical() {
        IpAddr::V4(a) => (1, 24, a.octets()[..3].to_vec()),
        IpAddr::V6(a) => (2, 56, a.octets()[..7].to_vec()),
    };
    let mut data = Vec::with_capacity(4 + octets.len());
    data.extend_from_slice(&family.to_be_bytes());
    data.extend_from_slice(&[prefix, 0]);
    data.extend_from_slice(&octets);
    push_option_vec(query, OPT_ECS, &data);
}

/// The client block ECS is sent for (and scoped answers are cached by): /24 or /56. A scope wider
/// than the block covers it; a narrower one is treated as the source prefix (RFC 7871 §7.3.1).
fn ecs_block(client: IpAddr) -> [u8; 8] {
    let mut key = [0u8; 8];
    match client.to_canonical() {
        IpAddr::V4(a) => {
            key[0] = 4;
            key[1..4].copy_from_slice(&a.octets()[..3]);
        }
        IpAddr::V6(a) => {
            key[0] = 6;
            key[1..8].copy_from_slice(&a.octets()[..7]);
        }
    }
    key
}

/// SCOPE PREFIX-LENGTH of the ECS option of a response (0 = none, or not client specific).
fn ecs_scope(response: &[u8]) -> u8 {
    let Some(opt) = wire::trailing_opt(response) else {
        return 0;
    };
    let mut pos = opt + 11;
    while let (Some(code), Some(len)) = (be16(response, pos), be16(response, pos + 2)) {
        let data = pos + 4;
        if code == OPT_ECS {
            return response.get(data + 3).copied().unwrap_or(0);
        }
        pos = data + usize::from(len);
    }
    0
}

fn be16(buf: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]))
}

/// RFC 1918 / 4193, loopback, link-local and unspecified addresses (DNS rebinding targets).
fn rebinding_target(r: &Rec) -> bool {
    let ip = match (r.rtype, r.rdata.len()) {
        (TYPE_A, 4) => <[u8; 4]>::try_from(&*r.rdata).map(IpAddr::from),
        (TYPE_AAAA, 16) => <[u8; 16]>::try_from(&*r.rdata).map(IpAddr::from),
        _ => return false,
    };
    ip.is_ok_and(|ip| match ip.to_canonical() {
        IpAddr::V4(a) => {
            a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified()
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                || a.is_unspecified()
        }
    })
}

/// Turns an entry pointing into private space into NXDOMAIN (with EDE 15 when enabled).
fn block_rebinding(entry: &mut Entry, ede: bool) {
    entry.rcode = wire::rcode::NXDOMAIN;
    entry.answer.clear();
    entry.authority.clear();
    entry.additional.clear();
    entry.ttl = entry.ttl.min(REBINDING_TTL);
    entry.dnssec = Validation::Insecure;
    entry.ede = ede.then_some(EDE_BLOCKED);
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

fn to_recs(records: &[Record], keep: impl Fn(&Record) -> bool, ttl: (u32, u32)) -> Vec<Rec> {
    records
        .iter()
        .filter(|r| keep(r))
        .filter_map(|r| {
            Some(Rec {
                owner: wire_name(&r.name),
                rtype: r.record_type().into(),
                ttl: r.ttl.max(ttl.0).min(ttl.1),
                rdata: wire_rdata(&r.data)?,
            })
        })
        .collect()
}

/// Builds a cache entry from an upstream response: answers (positive) or the SOA (negative, RFC 2308).
/// Positive TTLs are kept within `[cache_min_ttl, cache_max_ttl]`; the negative TTL is
/// min(SOA MINIMUM, SOA TTL, `negative_ttl_max`).
fn entry_from_message(name: &Name, qtype: RecordType, m: &Message, policy: &Policy) -> Entry {
    let rcode = u8::try_from(u16::from(m.metadata.response_code) & 0x0F).unwrap_or(2);
    let bounds = (policy.cache_min_ttl, policy.cache_max_ttl);
    let answer = to_recs(&m.answers, |_| true, bounds);
    // Negative: SOA; always: NSEC/NSEC3 (denial or wildcard proof); with the RRSIGs over them.
    let negative = answer.is_empty();
    let mut authority = to_recs(
        &m.authorities,
        |r| {
            let rtype = match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(s)) => s.input().type_covered,
                _ => r.record_type(),
            };
            matches!(rtype, RecordType::NSEC | RecordType::NSEC3)
                || (negative && rtype == RecordType::SOA)
        },
        (0, u32::MAX),
    );
    let ttl = if negative {
        m.authorities
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            })
            .unwrap_or(0)
            .min(policy.negative_ttl_max)
    } else {
        answer.iter().map(|r| r.ttl).min().unwrap_or(0)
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
        ede: None,
    }
}

/// Appends one EDNS option to the trailing OPT record of `buf` (slow path).
fn push_option_vec(buf: &mut Vec<u8>, code: u16, data: &[u8]) {
    let len = buf.len();
    buf.resize(len + 4 + data.len(), 0);
    let limit = buf.len();
    match wire::push_option(buf, len, limit, code, data) {
        Some(n) => buf.truncate(n),
        None => buf.truncate(len),
    }
}

/// EDE of a DNSSEC failure: the specific code when the validator named the missing piece.
fn bogus_ede(why: &str) -> u16 {
    match why {
        "no DNSKEY RRset" => EDE_DNSKEY_MISSING,
        "missing RRSIG" => EDE_RRSIGS_MISSING,
        "missing NSEC/NSEC3 denial proof" => EDE_NSEC_MISSING,
        _ => EDE_DNSSEC_BOGUS,
    }
}

/// Appends an Extended DNS Error (RFC 8914) to the OPT record that ends `buf`.
fn push_ede(buf: &mut Vec<u8>, info_code: u16) {
    push_option_vec(buf, cache::EDE, &info_code.to_be_bytes());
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

    fn response(answers: &[(&str, u32)], soa: Option<(u32, u32)>) -> Message {
        use hickory_proto::rr::rdata::{A, SOA};
        let mut m = Message::new(1, MessageType::Response, OpCode::Query);
        let name = Name::from_ascii("www.example.").expect("name");
        for (ip, ttl) in answers {
            let ip: Ipv4Addr = ip.parse().expect("ip");
            m.answers
                .push(Record::from_rdata(name.clone(), *ttl, RData::A(A(ip))));
        }
        if let Some((ttl, minimum)) = soa {
            let apex = Name::from_ascii("example.").expect("apex");
            let soa = SOA::new(apex.clone(), apex.clone(), 1, 3600, 600, 86_400, minimum);
            m.authorities
                .push(Record::from_rdata(apex, ttl, RData::SOA(soa)));
        }
        m
    }

    /// A8: positive TTLs are clamped to [min, max]; negative = min(SOA TTL, MINIMUM, cap).
    #[test]
    fn cache_ttl_limits() {
        let name = Name::from_ascii("www.example.").expect("name");
        let policy = Policy {
            cache_min_ttl: 60,
            cache_max_ttl: 600,
            negative_ttl_max: 120,
            ..Policy::default()
        };
        let low = entry_from_message(
            &name,
            RecordType::A,
            &response(&[("192.0.2.1", 5)], None),
            &policy,
        );
        assert_eq!(
            (low.ttl, low.answer[0].ttl),
            (60, 60),
            "raised to the minimum"
        );
        let high = entry_from_message(
            &name,
            RecordType::A,
            &response(&[("192.0.2.1", 9000)], None),
            &policy,
        );
        assert_eq!(high.ttl, 600, "capped at the maximum");
        let neg = |ttl, minimum| {
            entry_from_message(
                &name,
                RecordType::A,
                &response(&[], Some((ttl, minimum))),
                &policy,
            )
            .ttl
        };
        assert_eq!(neg(3600, 30), 30, "SOA MINIMUM");
        assert_eq!(neg(20, 300), 20, "SOA TTL");
        assert_eq!(neg(3600, 3600), 120, "negative_ttl_max");
    }

    #[test]
    fn rebinding_filter_matches_private_space_only() {
        let rec = |rtype, rdata: &[u8]| Rec {
            owner: Box::from(&b"\x01a\x00"[..]),
            rtype,
            ttl: 60,
            rdata: rdata.into(),
        };
        for private in [
            [10, 1, 2, 3],
            [192, 168, 0, 1],
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [172, 20, 0, 1],
        ] {
            assert!(rebinding_target(&rec(TYPE_A, &private)), "{private:?}");
        }
        assert!(!rebinding_target(&rec(TYPE_A, &[192, 0, 2, 1])));
        let ula: Ipv6Addr = "fd00::1".parse().expect("ula");
        let public: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        let mapped: Ipv6Addr = "::ffff:10.0.0.1".parse().expect("mapped");
        assert!(rebinding_target(&rec(TYPE_AAAA, &ula.octets())));
        assert!(rebinding_target(&rec(TYPE_AAAA, &mapped.octets())));
        assert!(!rebinding_target(&rec(TYPE_AAAA, &public.octets())));
        let mut entry = entry_from_message(
            &Name::from_ascii("www.example.").expect("name"),
            RecordType::A,
            &response(&[("10.0.0.5", 300)], None),
            &Policy::default(),
        );
        block_rebinding(&mut entry, true);
        assert_eq!(
            (entry.rcode, entry.answer.len(), entry.ede),
            (3, 0, Some(EDE_BLOCKED))
        );
    }

    #[test]
    fn negative_trust_anchors_are_label_aligned() {
        let active = Active::new(Policy {
            negative_trust_anchors: vec!["corp.test".into()],
            ..Policy::default()
        });
        assert!(active.under_nta(b"\x03www\x04CORP\x04test\x00"));
        assert!(active.under_nta(b"\x04corp\x04test\x00"));
        assert!(!active.under_nta(b"\x05xcorp\x04test\x00"));
        assert!(!Mode::of(&active, 0, b"\x01a\x04corp\x04test\x00").validate);
        assert!(Mode::of(&active, 0, b"\x01a\x04test\x00").validate);
    }

    #[test]
    fn case_randomization_keeps_the_name() {
        let name = Name::from_ascii("www.Some-Long-Example.test.").expect("name");
        for _ in 0..8 {
            let mixed = randomize_case(&name);
            assert!(mixed.to_ascii().eq_ignore_ascii_case(&name.to_ascii()));
        }
    }

    #[test]
    fn ecs_option_round_trip() {
        let q = build_query(
            &Name::from_ascii("a.").expect("n"),
            RecordType::A,
            true,
            false,
            false,
        )
        .expect("query");
        let mut with = q.clone();
        push_ecs(&mut with, "192.0.2.77".parse().expect("ip"));
        assert_eq!(
            with.len(),
            q.len() + 4 + 7,
            "family, prefixes and 3 address bytes"
        );
        assert_eq!(&with[with.len() - 7..], &[0, 1, 24, 0, 192, 0, 2]);
        assert_eq!(ecs_scope(&with), 0);
        let last = with.len() - 4;
        with[last] = 24; // as if the upstream answered with scope /24
        assert_eq!(ecs_scope(&with), 24);
    }

    #[test]
    fn default_hints_cover_both_families() {
        let hints = default_root_hints();
        assert_eq!(hints.iter().filter(|h| h.is_ipv4()).count(), 13);
        assert_eq!(hints.iter().filter(|h| h.is_ipv6()).count(), 13);
    }
}
