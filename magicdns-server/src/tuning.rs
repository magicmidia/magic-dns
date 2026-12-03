//! Settings derived from the node runtime (`runtime::current()`, docs/16 §2.6) for the protocol and
//! resolver code (workstream A). They are rebuilt only when the runtime snapshot changes (start, B3
//! remote config, B7 reload), so the hot path pays two atomic loads and no parsing. Zero values of a
//! runtime that was never installed (tests) fall back to the TOML defaults.

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use magic_dns_resolver::{AddressFamily, Forwarder, Policy, RecursionMode, Resolver};

use crate::acl::{Cidr, CidrSet};
use crate::runtime::{self, Runtime};

/// Query log filter (`[telemetry] query_log_level`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    #[default]
    All,
    /// Only RCODE ≠ NOERROR, blocked and rewritten queries.
    ErrorsAndBlocks,
    Off,
}

/// Everything A reads from the runtime, parsed once per snapshot.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // one switch per setting
pub struct Tuned {
    /// `[acl]` (docs/12 §6): `deny` wins; a non-empty `allow` refuses everyone else.
    pub acl_allow: CidrSet,
    pub acl_deny: CidrSet,
    /// `[recursion] allow`: clients that get recursion.
    pub recursion_allow: CidrSet,
    pub rrl: crate::rrl::Params,
    pub nsid: Option<Box<[u8]>>,
    pub cookies: bool,
    pub extended_errors: bool,
    pub hide_version: bool,
    pub refuse_any: bool,
    /// `[hardening] minimal_responses`: `false` adds the zone NS and their addresses to answers.
    pub minimal_responses: bool,
    pub max_tcp_connections: usize,
    pub max_inflight_per_client: u32,
    pub log_level: LogLevel,
    /// 1–100.
    pub sample_percent: u32,
    /// `logging.anonymize_ip`: client addresses leave the node truncated (IPv4 /24, IPv6 /48).
    pub anonymize_ip: bool,
    /// `logging.ignore_monitoring`: QNAMEs of the monitoring probes (lowercase wire form) kept out of
    /// the query log; empty when off.
    pub monitoring_names: Vec<Box<[u8]>>,
    pub tls13_only: bool,
    /// `[tls] doq_zero_rtt`: answer plain queries from 0-RTT data.
    pub doq_zero_rtt: bool,
    pub session_resumption: bool,
    pub dot_idle: Duration,
    pub edns_padding: bool,
    pub doh_http3: bool,
    pub doh_trusted_proxies: CidrSet,
    pub xot: bool,
    pub xot_mutual_tls: bool,
    /// RFC 9462 SVCB RDATAs for `_dns.resolver.arpa` (empty = DDR off).
    pub ddr: Vec<Vec<u8>>,
}

/// The node name (`[sync] node_name`), for NSID `{name}`, `hostname.bind` and DDR targets.
static NODE_NAME: OnceLock<String> = OnceLock::new();
/// The resolver whose [`Policy`] follows the runtime.
static RESOLVER: OnceLock<Arc<Resolver>> = OnceLock::new();
static TUNED: LazyLock<ArcSwapOption<(Arc<Runtime>, Tuned)>> = LazyLock::new(ArcSwapOption::empty);

/// Set once at start, before the listeners.
pub fn set_node_name(name: &str) {
    let _ = NODE_NAME.set(name.to_owned());
}

#[must_use]
pub fn node_name() -> &'static str {
    NODE_NAME.get().map_or("", String::as_str)
}

/// Makes `resolver` follow the runtime's `[recursion]`/`[edns]` sections from now on.
pub fn attach_resolver(resolver: &Arc<Resolver>) {
    if RESOLVER.set(Arc::clone(resolver)).is_ok() {
        resolver.set_policy(policy(&runtime::current()));
    }
}

/// The settings in force; rebuilt (and pushed to the resolver) when the runtime changed.
pub fn get() -> Arc<(Arc<Runtime>, Tuned)> {
    let rt = runtime::current();
    if let Some(t) = TUNED.load_full() {
        if Arc::ptr_eq(&t.0, &rt) {
            return t;
        }
    }
    let tuned = Arc::new((Arc::clone(&rt), Tuned::from_runtime(&rt)));
    magic_dns_core::wire::set_udp_payload(match rt.edns.udp_payload_size {
        0 => magic_dns_core::wire::EDNS_UDP,
        n => u16::try_from(n).unwrap_or(4096),
    });
    if let Some(resolver) = RESOLVER.get() {
        resolver.set_policy(policy(&rt));
    }
    TUNED.store(Some(Arc::clone(&tuned)));
    tuned
}

fn cidrs(list: &[String], what: &str) -> CidrSet {
    list.iter()
        .filter_map(|c| match Cidr::parse(c) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(entry = %c, error = %e, "{what}: invalid entry ignored");
                None
            }
        })
        .collect()
}

impl Tuned {
    /// Query ACL (docs/12 §6, runtime `[acl]`): `deny` wins over everything, zone transfers
    /// included; a non-empty `allow` refuses the rest.
    #[must_use]
    pub fn refuses(&self, ip: std::net::IpAddr) -> bool {
        self.acl_deny.contains(ip) || (!self.acl_allow.is_empty() && !self.acl_allow.contains(ip))
    }

    fn from_runtime(rt: &Runtime) -> Self {
        let r = &rt.rrl;
        let nsid = match rt.edns.nsid.as_str() {
            "" => None,
            s => Some(
                s.replace("{name}", node_name())
                    .into_bytes()
                    .into_boxed_slice(),
            ),
        };
        Self {
            acl_allow: cidrs(&rt.acl.allow, "[acl] allow"),
            acl_deny: cidrs(&rt.acl.deny, "[acl] deny"),
            recursion_allow: cidrs(&rt.recursion.allow, "[recursion] allow"),
            rrl: crate::rrl::Params {
                enabled: r.enabled,
                rate: r.responses_per_second,
                errors_rate: r.errors_per_second,
                window_secs: r.window_secs,
                slip: r.slip,
                v4_prefix: u8::try_from(r.v4_prefix).unwrap_or(24),
                v6_prefix: u8::try_from(r.v6_prefix).unwrap_or(56),
                exempt: cidrs(&r.exempt, "[rrl] exempt"),
                log_only: r.log_only,
            },
            nsid,
            cookies: rt.edns.cookies,
            extended_errors: rt.edns.extended_errors,
            hide_version: rt.hardening.hide_version,
            refuse_any: rt.hardening.refuse_any,
            minimal_responses: rt.hardening.minimal_responses,
            max_tcp_connections: match rt.hardening.max_tcp_connections {
                0 => 512,
                n => usize::try_from(n).unwrap_or(usize::MAX),
            },
            max_inflight_per_client: rt.recursion.max_inflight_per_client,
            log_level: match rt.logging.query_log_level.as_str() {
                "off" => LogLevel::Off,
                "errors_and_blocks" => LogLevel::ErrorsAndBlocks,
                _ => LogLevel::All,
            },
            sample_percent: match rt.logging.sample_percent {
                0 => 100,
                n => n.min(100),
            },
            anonymize_ip: rt.logging.anonymize_ip,
            monitoring_names: if rt.logging.ignore_monitoring {
                rt.logging
                    .monitoring_names
                    .iter()
                    .map(String::as_str)
                    .filter_map(wire_name)
                    .collect()
            } else {
                Vec::new()
            },
            tls13_only: rt.listen.tls_min_version == "1.3",
            doq_zero_rtt: rt.listen.doq_zero_rtt,
            session_resumption: rt.listen.tls_session_resumption,
            dot_idle: Duration::from_secs(u64::from(match rt.listen.tcp_idle_secs {
                0 => 30,
                n => n,
            })),
            edns_padding: rt.listen.edns_padding,
            doh_http3: rt.listen.doh_http3,
            doh_trusted_proxies: cidrs(&rt.listen.doh_trusted_proxies, "[tls] doh_trusted_proxies"),
            xot: rt.listen.xot,
            xot_mutual_tls: rt.listen.xot_mutual_tls,
            ddr: if rt.listen.ddr {
                ddr_records(rt)
            } else {
                Vec::new()
            },
        }
    }
}

/// `www.example.` → lowercase wire form (`None` = a label longer than 63).
fn wire_name(text: &str) -> Option<Box<[u8]>> {
    let mut out = Vec::with_capacity(text.len() + 2);
    for label in text
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        out.push(u8::try_from(label.len()).ok().filter(|&n| n < 64)?);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    Some(out.into())
}

/// The resolver settings of a runtime (`[recursion]` + `[edns] extended_errors/client_subnet`).
#[must_use]
pub fn policy(rt: &Runtime) -> Policy {
    let r = &rt.recursion;
    Policy {
        aggressive_nsec: r.aggressive_nsec,
        mode: match r.mode.as_str() {
            "forward_first" => RecursionMode::ForwardFirst,
            "forward_only" => RecursionMode::ForwardOnly,
            _ => RecursionMode::Recursive,
        },
        forwarders: r
            .upstreams
            .iter()
            .map(|u| Forwarder {
                target: u.target.clone(),
                spki_pin: (!u.spki_pin.is_empty()).then(|| u.spki_pin.clone()),
            })
            .collect(),
        strict_tls: r.strict_tls,
        cache_min_ttl: r.cache_min_ttl,
        cache_max_ttl: match r.cache_max_ttl {
            0 => 86_400,
            n => n,
        },
        negative_ttl_max: r.negative_ttl_max,
        serve_stale: r.serve_stale,
        prefetch: r.prefetch,
        prefetch_percent: u8::try_from(r.prefetch_percent).unwrap_or(99),
        dnssec_validation: r.dnssec_validation,
        negative_trust_anchors: r.negative_trust_anchors.clone(),
        qname_minimization: r.qname_minimization,
        case_randomization: r.case_randomization,
        rebinding_protection: r.rebinding_protection,
        address_family: match r.address_family.as_str() {
            "ipv4" => AddressFamily::Ipv4,
            "ipv6" => AddressFamily::Ipv6,
            _ => AddressFamily::Auto,
        },
        dns64_prefix: r.dns64_prefix.parse().ok(),
        extended_errors: rt.edns.extended_errors,
        client_subnet: rt.edns.client_subnet,
    }
}

/// Node name in wire form (root when unset).
fn node_wire() -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for label in node_name()
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        let Ok(len) = u8::try_from(label.len()) else {
            return vec![0];
        };
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn first_port(addrs: &[String]) -> Option<u16> {
    addrs
        .iter()
        .find_map(|a| a.parse::<SocketAddr>().ok())
        .map(|a| a.port())
}

/// SVCB RDATA (RFC 9460): priority, target, then `alpn` (1), `port` (3) and `dohpath` (7) in key order.
fn svcb(priority: u16, target: &[u8], alpn: &[&str], port: u16, dohpath: Option<&str>) -> Vec<u8> {
    let mut rdata = priority.to_be_bytes().to_vec();
    rdata.extend_from_slice(target);
    let mut alpn_value = Vec::new();
    for id in alpn {
        alpn_value.push(u8::try_from(id.len()).unwrap_or(0));
        alpn_value.extend_from_slice(id.as_bytes());
    }
    let mut param = |key: u16, value: &[u8]| {
        rdata.extend_from_slice(&key.to_be_bytes());
        rdata.extend_from_slice(&u16::try_from(value.len()).unwrap_or(0).to_be_bytes());
        rdata.extend_from_slice(value);
    };
    param(1, &alpn_value);
    param(3, &port.to_be_bytes());
    if let Some(path) = dohpath {
        param(7, path.as_bytes());
    }
    rdata
}

/// DDR (RFC 9462 §4): one SVCB per encrypted transport this node listens on.
fn ddr_records(rt: &Runtime) -> Vec<Vec<u8>> {
    let target = node_wire();
    let mut records = Vec::new();
    if let Some(port) = first_port(&rt.listen.dot) {
        records.push(svcb(1, &target, &["dot"], port, None));
    }
    if let Some(port) = first_port(&rt.listen.doh) {
        let path = match rt.listen.doh_path.trim_end_matches('/') {
            "" => "/dns-query",
            p => p,
        };
        let alpn: &[&str] = if rt.listen.doh_http3 {
            &["h2", "h3"]
        } else {
            &["h2"]
        };
        records.push(svcb(
            2,
            &target,
            alpn,
            port,
            Some(&format!("{path}{{?dns}}")),
        ));
    }
    if let Some(port) = first_port(&rt.listen.doq) {
        records.push(svcb(3, &target, &["doq"], port, None));
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svcb_rdata_layout() {
        let r = svcb(2, &[0], &["h2", "h3"], 443, Some("/q{?dns}"));
        assert_eq!(&r[..3], &[0, 2, 0], "priority 2, target root");
        assert_eq!(&r[3..7], &[0, 1, 0, 6], "alpn, 6 bytes");
        assert_eq!(&r[7..13], b"\x02h2\x02h3");
        assert_eq!(&r[13..19], &[0, 3, 0, 2, 1, 187], "port 443");
        assert_eq!(&r[19..23], &[0, 7, 0, 8]);
        assert_eq!(&r[23..], b"/q{?dns}");
    }

    #[test]
    fn runtime_maps_to_the_resolver_policy() {
        let mut rt = Runtime::default();
        rt.recursion.mode = "forward_first".into();
        rt.recursion.address_family = "ipv6".into();
        rt.recursion.upstreams = vec![magic_dns_proto::v1::UpstreamDef {
            target: "quic://192.0.2.1@dns.example".into(),
            spki_pin: String::new(),
        }];
        rt.recursion.dns64_prefix = "64:ff9b::".into();
        let p = policy(&rt);
        assert_eq!(p.mode, RecursionMode::ForwardFirst);
        assert_eq!(p.address_family, AddressFamily::Ipv6);
        assert_eq!(p.forwarders[0].spki_pin, None);
        assert_eq!(p.cache_max_ttl, 86_400, "unset → default");
        assert!(p.dns64_prefix.is_some());
        let t = Tuned::from_runtime(&rt);
        assert_eq!((t.max_tcp_connections, t.sample_percent), (512, 100));
        assert_eq!(t.log_level, LogLevel::All);
    }

    /// M-CFG-LOGS: monitoring names only count with `ignore_monitoring`, as lowercase wire names.
    #[test]
    fn monitoring_names_follow_ignore_monitoring() {
        let mut rt = Runtime::default();
        rt.logging.monitoring_names = vec!["Mon.Example.".into(), "x".repeat(64)];
        assert_eq!(Tuned::from_runtime(&rt).monitoring_names.len(), 0);
        rt.logging.ignore_monitoring = true;
        let t = Tuned::from_runtime(&rt);
        assert_eq!(t.monitoring_names.len(), 1, "a 64-byte label is no name");
        assert_eq!(&*t.monitoring_names[0], b"\x03mon\x07example\x00");
    }
}
