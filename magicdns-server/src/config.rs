//! `magic-dnsd.toml` configuration.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub sync: SyncConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub recursion: RecursionConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub dnstap: DnstapConfig,
    #[serde(default)]
    pub acl: AclConfig,
    #[serde(default)]
    pub rrl: RrlConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub edns: EdnsConfig,
    #[serde(default)]
    pub hardening: HardeningConfig,
    #[serde(default)]
    pub transfer: TransferConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
}

/// Encrypted transports (docs/12 §5). Each list empty = that transport off.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // one switch per TOML key
pub struct TlsConfig {
    /// DNS over TLS listeners (TCP), e.g. `[::]:853`.
    #[serde(default)]
    pub dot: Vec<SocketAddr>,
    /// DNS over HTTPS: HTTP/2 (and 1.1) on TCP and HTTP/3 on UDP, same port, e.g. `[::]:443`.
    #[serde(default)]
    pub doh: Vec<SocketAddr>,
    /// DNS over QUIC listeners (UDP), e.g. `[::]:853`.
    #[serde(default)]
    pub doq: Vec<SocketAddr>,
    #[serde(default = "default_doh_path")]
    pub doh_path: String,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// `"control-plane"`: certificate issued/stored by the Control Plane (ACME or custom).
    pub source: Option<String>,
    /// Minimum TLS version: `"1.2"` or `"1.3"` (A15).
    #[serde(default = "default_tls_min_version")]
    pub min_version: String,
    /// edns-tcp-keepalive / idle timeout of encrypted connections.
    #[serde(default = "n::<30>")]
    pub tcp_idle_secs: u32,
    #[serde(default = "yes")]
    pub edns_padding: bool,
    #[serde(default = "yes")]
    pub session_resumption: bool,
    #[serde(default)]
    pub doq_zero_rtt: bool,
    #[serde(default = "yes")]
    pub doh_http3: bool,
    #[serde(default)]
    pub doh_trusted_proxies: Vec<String>,
    /// AXFR/IXFR over TLS (RFC 9103) on the `DoT` port.
    #[serde(default)]
    pub xot: bool,
    #[serde(default)]
    pub xot_mutual_tls: bool,
    /// Discovery of Designated Resolvers (RFC 9462).
    #[serde(default)]
    pub ddr: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            dot: Vec::new(),
            doh: Vec::new(),
            doq: Vec::new(),
            doh_path: default_doh_path(),
            cert_file: None,
            key_file: None,
            source: None,
            min_version: default_tls_min_version(),
            tcp_idle_secs: 30,
            edns_padding: true,
            session_resumption: true,
            doq_zero_rtt: false,
            doh_http3: true,
            doh_trusted_proxies: Vec::new(),
            xot: false,
            xot_mutual_tls: false,
            ddr: false,
        }
    }
}

impl TlsConfig {
    #[must_use]
    pub fn uses_control_plane(&self) -> bool {
        self.source.as_deref() == Some("control-plane")
    }
}

fn default_doh_path() -> String {
    "/dns-query".into()
}

fn default_tls_min_version() -> String {
    "1.2".into()
}

/// Numeric serde default.
fn n<const N: u32>() -> u32 {
    N
}

/// Who may query this node at all (docs/12 §6): `deny` wins; a non-empty `allow` closes the rest.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclConfig {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// UDP Response Rate Limiting (docs/12 §6); off with `responses_per_second = 0`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RrlConfig {
    #[serde(default)]
    pub responses_per_second: u32,
    #[serde(default = "default_slip")]
    pub slip: u32,
    #[serde(default = "default_v4_prefix")]
    pub ipv4_prefix: u8,
    #[serde(default = "default_v6_prefix")]
    pub ipv6_prefix: u8,
    #[serde(default)]
    pub exempt: Vec<String>,
    /// Error responses per second; 0 = `responses_per_second` (A13).
    #[serde(default)]
    pub errors_per_second: u32,
    #[serde(default = "n::<15>")]
    pub window_secs: u32,
    /// Count what would be limited without limiting it.
    #[serde(default)]
    pub log_only: bool,
}

impl Default for RrlConfig {
    fn default() -> Self {
        Self {
            responses_per_second: 0,
            slip: default_slip(),
            ipv4_prefix: default_v4_prefix(),
            ipv6_prefix: default_v6_prefix(),
            exempt: Vec::new(),
            errors_per_second: 0,
            window_secs: 15,
            log_only: false,
        }
    }
}

fn default_slip() -> u32 {
    2
}

fn default_v4_prefix() -> u8 {
    24
}

fn default_v6_prefix() -> u8 {
    56
}

/// Query logs shipped to the Control Plane (docs/11).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Events kept while the shipper catches up (drop-oldest beyond it).
    #[serde(default = "default_telemetry_buffer")]
    pub buffer: usize,
    /// Ship the answer RDATAs with each query log (A9).
    #[serde(default = "yes")]
    #[allow(dead_code)] // Onda 12: read by A9
    pub answers: bool,
    /// 1–100.
    #[serde(default = "n::<100>")]
    pub sample_percent: u32,
    /// `all` | `errors_and_blocks` | `off`.
    #[serde(default = "default_query_log_level")]
    pub query_log_level: String,
    /// Ship daemon logs to the Control Plane (`PushNodeLogs`, B12).
    #[serde(default = "yes")]
    pub system_logs: bool,
    /// `debug` | `info` | `notice` | `warn` | `error`.
    #[serde(default = "default_system_log_level")]
    pub system_log_level: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            buffer: default_telemetry_buffer(),
            answers: true,
            sample_percent: 100,
            query_log_level: default_query_log_level(),
            system_logs: true,
            system_log_level: default_system_log_level(),
        }
    }
}

fn default_telemetry_buffer() -> usize {
    16_384
}

fn default_query_log_level() -> String {
    "all".into()
}

fn default_system_log_level() -> String {
    "info".into()
}

/// Prometheus text endpoint (`GET /metrics`), off unless `listen` is set.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    pub listen: Option<std::net::SocketAddr>,
}

/// `DNSTap` output (Frame Streams), off unless `socket` or `tcp` is set (docs/11 §8).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnstapConfig {
    /// Unix socket of the collector (e.g. `fstrm_capture -u`).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub socket: Option<PathBuf>,
    /// TCP collector, `host:port`.
    pub tcp: Option<String>,
    /// `identity` field of the messages (default: the node name).
    pub identity: Option<String>,
}

/// Recursive resolution and forwarding (Onda 5, docs/09). Only clients in `allow` get recursion;
/// everyone else keeps the authoritative-only behaviour (REFUSED outside local zones).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // one switch per TOML key
pub struct RecursionConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Client networks allowed to recurse (CIDR). Default: loopback only; operators add their internal
    /// networks explicitly (behind SNAT/proxies a private source address may be an Internet client).
    #[serde(default = "default_allow")]
    pub allow: Vec<String>,
    /// Global forwarders (docs/09 formats). Empty = iterate from the root hints.
    #[serde(default)]
    pub forwarders: Vec<String>,
    #[serde(default = "default_cache_entries")]
    pub cache_entries: u64,
    /// Approximate byte ceiling of the L1 cache in MiB (0 = `cache_entries` only).
    #[serde(default)]
    pub cache_max_mb: u32,
    /// RFC 8767 serve-stale window (0 disables it).
    #[serde(default = "default_stale")]
    pub serve_stale_secs: u64,
    /// DNS64 /96 prefix, e.g. `64:ff9b::` (RFC 6147). Absent = off.
    #[serde(default)]
    pub dns64_prefix: Option<std::net::Ipv6Addr>,
    /// Root hints override (IP addresses). Empty = built-in IANA root servers.
    #[serde(default)]
    pub root_hints: Vec<std::net::IpAddr>,
    #[serde(default = "default_query_timeout")]
    pub query_timeout_ms: u64,
    /// Concurrent recursive resolutions; beyond it clients get SERVFAIL (memory bound under floods).
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    /// Validate DNSSEC on recursive answers (docs/12 §3): AD for secure, SERVFAIL for bogus.
    #[serde(default = "yes")]
    pub dnssec_validation: bool,
    /// `recursive` | `forward_first` | `forward_only` (A14; today a non-empty `forwarders` acts as
    /// `forward_only`).
    #[serde(default = "default_recursion_mode")]
    pub mode: String,
    /// `auto` | `ipv4` | `ipv6` (A7).
    #[serde(default = "default_address_family")]
    pub address_family: String,
    #[serde(default)]
    pub cache_min_ttl_secs: u32,
    #[serde(default = "n::<86_400>")]
    pub cache_max_ttl_secs: u32,
    #[serde(default = "n::<3600>")]
    pub negative_ttl_max_secs: u32,
    #[serde(default = "yes")]
    pub prefetch: bool,
    /// Refresh when this share of the TTL has elapsed (50–99).
    #[serde(default = "n::<90>")]
    pub prefetch_percent: u32,
    #[serde(default = "yes")]
    pub qname_minimization: bool,
    #[serde(default)]
    pub aggressive_nsec: bool,
    /// DNS 0x20.
    #[serde(default)]
    pub case_randomization: bool,
    #[serde(default)]
    pub rebinding_protection: bool,
    #[serde(default = "n::<100>")]
    pub max_inflight_per_client: u32,
    #[serde(default)]
    pub negative_trust_anchors: Vec<String>,
    /// Encrypted upstreams never fall back to cleartext.
    #[serde(default)]
    pub strict_tls: bool,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow: default_allow(),
            forwarders: Vec::new(),
            cache_entries: default_cache_entries(),
            cache_max_mb: 0,
            serve_stale_secs: default_stale(),
            dns64_prefix: None,
            root_hints: Vec::new(),
            query_timeout_ms: default_query_timeout(),
            max_inflight: default_max_inflight(),
            dnssec_validation: true,
            mode: default_recursion_mode(),
            address_family: default_address_family(),
            cache_min_ttl_secs: 0,
            cache_max_ttl_secs: 86_400,
            negative_ttl_max_secs: 3600,
            prefetch: true,
            prefetch_percent: 90,
            qname_minimization: true,
            aggressive_nsec: false,
            case_randomization: false,
            rebinding_protection: false,
            max_inflight_per_client: 100,
            negative_trust_anchors: Vec::new(),
            strict_tls: false,
        }
    }
}

fn yes() -> bool {
    true
}

fn default_recursion_mode() -> String {
    "recursive".into()
}

fn default_address_family() -> String {
    "auto".into()
}

fn default_allow() -> Vec<String> {
    ["127.0.0.0/8", "::1/128"].map(String::from).to_vec()
}

fn default_cache_entries() -> u64 {
    200_000
}

fn default_stale() -> u64 {
    86_400
}

fn default_query_timeout() -> u64 {
    1500
}

fn default_max_inflight() -> usize {
    4096
}

/// Local administration endpoint for magic-dns-cli / magic-dns-tui (docs/04 §2).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Unix socket (Unix only). Default `/run/magic-dns/daemon.sock`.
    #[serde(default = "default_socket")]
    #[cfg_attr(not(unix), allow(dead_code))] // Unix sockets only exist on Unix
    pub socket: Option<PathBuf>,
    /// Loopback TCP listener, for platforms without Unix sockets (e.g. Windows dev).
    #[serde(default)]
    pub listen: Option<SocketAddr>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            socket: default_socket(),
            listen: None,
        }
    }
}

#[allow(clippy::unnecessary_wraps)] // serde default must match the field type
fn default_socket() -> Option<PathBuf> {
    cfg!(unix).then(|| PathBuf::from("/run/magic-dns/daemon.sock"))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// UDP and TCP listen addresses (IPv4 and IPv6, ADR-006).
    pub listen: Vec<SocketAddr>,
    /// UDP workers per address, each with its own `SO_REUSEPORT` socket (0 = one per CPU; Linux).
    #[serde(default)]
    pub workers: usize,
    /// Pin each UDP worker to one CPU (Linux).
    #[serde(default)]
    pub cpu_pinning: bool,
    /// `io_uring` receive loop (build feature `io-uring`); falls back to epoll when refused.
    #[serde(default)]
    pub io_uring: bool,
    /// Datagrams per `recvmmsg`/`sendmmsg` (1–64).
    #[serde(default = "default_batch")]
    pub udp_batch: usize,
}

fn default_batch() -> usize {
    32
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub path: PathBuf,
    #[serde(default = "default_map_size_mb")]
    pub map_size_mb: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    /// magic-dns-gateway endpoint, e.g. `https://gateway.corp:50051`.
    pub gateway: String,
    /// Node name presented at registration (e.g. `ns1.edge.corp`).
    pub node_name: String,
    /// Internal CA certificate used to authenticate the gateway (and NATS) before registration.
    pub ca_file: PathBuf,
    /// TLS server name of the gateway when it differs from the URL host.
    #[serde(default)]
    pub gateway_tls_name: Option<String>,
    #[serde(default = "default_nats")]
    pub nats: String,
    /// Reconciliation interval while NATS is down; with NATS up it is 6× longer.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
    /// Accept `NodeConfig` from the Control Plane (B3); `false` = TOML only.
    #[serde(default = "yes")]
    pub remote_config: bool,
}

/// LMDB map size: an upper bound of virtual address space, not RAM (1M records ≈ 240 MB on disk).
fn default_map_size_mb() -> usize {
    4096
}

fn default_interval() -> u64 {
    5
}

fn default_heartbeat() -> u64 {
    10
}

fn default_nats() -> String {
    "tls://127.0.0.1:4222".into()
}

/// EDNS behaviour (A13).
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdnsConfig {
    /// Advertised/accepted UDP payload (512–4096).
    pub udp_payload_size: u16,
    /// NSID (RFC 5001); empty = off, `{name}` = node name.
    pub nsid: String,
    /// DNS Cookies (RFC 7873).
    pub cookies: bool,
    /// Extended DNS Errors (RFC 8914).
    pub extended_errors: bool,
    /// EDNS Client Subnet (RFC 7871), only when forwarding.
    pub client_subnet: bool,
}

impl Default for EdnsConfig {
    fn default() -> Self {
        Self {
            udp_payload_size: 1232,
            nsid: String::new(),
            cookies: false,
            extended_errors: true,
            client_subnet: false,
        }
    }
}

/// Response hardening (A13).
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // one switch per TOML key
pub struct HardeningConfig {
    pub hide_version: bool,
    pub minimal_responses: bool,
    /// RFC 8482.
    pub refuse_any: bool,
    pub require_tsig_for_transfer: bool,
    pub max_tcp_connections: u32,
}

impl Default for HardeningConfig {
    fn default() -> Self {
        Self {
            hide_version: true,
            minimal_responses: true,
            refuse_any: true,
            require_tsig_for_transfer: false,
            // Same as today's TCP listener limit (`server::MAX_TCP_CONNECTIONS`).
            max_tcp_connections: 512,
        }
    }
}

/// Zone transfers as primary and secondary (A2).
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransferConfig {
    /// `false` = AXFR only.
    pub ixfr: bool,
    /// IXFR journal: revisions kept per zone.
    pub journal_revisions: u32,
    /// IXFR journal: byte cap per zone.
    pub journal_max_bytes: u64,
    pub max_concurrent: u32,
    pub timeout_secs: u32,
    pub soa_check_secs: u32,
    pub weekly_full_axfr: bool,
    /// NOTIFY (RFC 1996) after a native/master zone changes (C31 "NOTIFY automático").
    pub notify: bool,
    /// `IP[:port]` notified for every zone, besides the zone's own `also_notify`.
    pub also_notify: Vec<String>,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            ixfr: true,
            journal_revisions: 50,
            journal_max_bytes: 8_388_608,
            max_concurrent: 10,
            timeout_secs: 120,
            soa_check_secs: 60,
            weekly_full_axfr: false,
            notify: true,
            also_notify: Vec::new(),
        }
    }
}

/// Local alert thresholds (B1).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertsConfig {
    pub sync_lag_secs: u32,
    pub cert_expiry_days: u32,
    pub cache_exhaustion_percent: u32,
    pub upstream_failures: u32,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            sync_lag_secs: 60,
            cert_expiry_days: 14,
            cache_exhaustion_percent: 95,
            upstream_failures: 3,
        }
    }
}

impl Config {
    /// # Errors
    /// Unreadable file or invalid TOML.
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_example_config() {
        let cfg: Config =
            toml::from_str(include_str!("../magic-dnsd.example.toml")).expect("valid example");
        assert_ne!(cfg.server.listen.len(), 0);
        assert_eq!(cfg.sync.interval_secs, 5);
        assert_eq!(cfg.sync.heartbeat_secs, 10);
    }

    #[test]
    fn parses_the_production_config() {
        let cfg: Config =
            toml::from_str(include_str!("../../magicdns-core/process/magic-dnsd.toml"))
                .expect("valid production example");
        assert!(cfg.admin.socket.is_some());
    }
}
