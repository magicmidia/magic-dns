//! Node runtime settings (docs/16 §2): the sections the Control Plane may override with a `NodeConfig`
//! (acl, rrl, recursion, listen, hardening, edns, logging, transfer), as one immutable snapshot swapped
//! atomically. Built from the TOML at start; B3 (remote config) and B7 (`reload`) recompose it, A reads
//! it with [`current`] at the points of use and never writes it.
//!
//! The sections are the `NodeConfig` messages themselves, so "a section present in the `NodeConfig`
//! replaces the whole section" is a plain field assignment.
#![allow(dead_code)] // read by workstreams A/B during Onda 12

use std::sync::{Arc, LazyLock};

use arc_swap::{ArcSwap, Guard};
use magic_dns_proto::v1::{
    AclSettings, EdnsSettings, HardeningSettings, ListenSettings, LoggingSettings,
    RecursionSettings, RrlSettings, TransferSettings, UpstreamDef,
};

use crate::config::Config;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Runtime {
    /// `NodeConfig` revision applied (0 = TOML only).
    pub config_revision: u64,
    pub acl: AclSettings,
    pub rrl: RrlSettings,
    pub recursion: RecursionSettings,
    pub listen: ListenSettings,
    pub hardening: HardeningSettings,
    pub edns: EdnsSettings,
    pub logging: LoggingSettings,
    pub transfer: TransferSettings,
}

/// Empty until `main` installs the TOML snapshot (before any listener starts).
static RUNTIME: LazyLock<ArcSwap<Runtime>> = LazyLock::new(ArcSwap::default);

/// The settings in force. Cheap (no refcount traffic): fine on the hot path.
pub fn current() -> Guard<Arc<Runtime>> {
    RUNTIME.load()
}

/// Swaps in a new snapshot (start, B3 remote config, B7 reload).
pub fn install(runtime: Runtime) {
    RUNTIME.store(Arc::new(runtime));
}

impl Runtime {
    /// The node settings as written in `magic-dnsd.toml`.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one flat field-by-field mapping of the TOML
    pub fn from_config(cfg: &Config) -> Self {
        let r = &cfg.recursion;
        let tls = &cfg.tls;
        let addrs = |v: &[std::net::SocketAddr]| v.iter().map(ToString::to_string).collect();
        Self {
            config_revision: 0,
            acl: AclSettings {
                allow: cfg.acl.allow.clone(),
                deny: cfg.acl.deny.clone(),
            },
            rrl: RrlSettings {
                enabled: cfg.rrl.responses_per_second > 0,
                responses_per_second: cfg.rrl.responses_per_second,
                errors_per_second: cfg.rrl.errors_per_second,
                window_secs: cfg.rrl.window_secs,
                slip: cfg.rrl.slip,
                v4_prefix: u32::from(cfg.rrl.ipv4_prefix),
                v6_prefix: u32::from(cfg.rrl.ipv6_prefix),
                exempt: cfg.rrl.exempt.clone(),
                log_only: cfg.rrl.log_only,
            },
            recursion: RecursionSettings {
                enabled: r.enabled,
                allow: r.allow.clone(),
                mode: r.mode.clone(),
                upstreams: r
                    .forwarders
                    .iter()
                    .map(|target| UpstreamDef {
                        target: target.clone(),
                        spki_pin: String::new(),
                    })
                    .collect(),
                strict_tls: r.strict_tls,
                cache_entries: r.cache_entries,
                cache_max_mb: r.cache_max_mb,
                cache_min_ttl: r.cache_min_ttl_secs,
                cache_max_ttl: r.cache_max_ttl_secs,
                negative_ttl_max: r.negative_ttl_max_secs,
                serve_stale: r.serve_stale_secs > 0,
                serve_stale_secs: u32::try_from(r.serve_stale_secs).unwrap_or(u32::MAX),
                prefetch: r.prefetch,
                prefetch_percent: r.prefetch_percent,
                dnssec_validation: r.dnssec_validation,
                negative_trust_anchors: r.negative_trust_anchors.clone(),
                qname_minimization: r.qname_minimization,
                aggressive_nsec: r.aggressive_nsec,
                case_randomization: r.case_randomization,
                max_inflight_per_client: r.max_inflight_per_client,
                dns64_prefix: r.dns64_prefix.map(|p| p.to_string()).unwrap_or_default(),
                rebinding_protection: r.rebinding_protection,
                address_family: r.address_family.clone(),
            },
            listen: ListenSettings {
                dot: addrs(&tls.dot),
                doh: addrs(&tls.doh),
                doq: addrs(&tls.doq),
                doh_path: tls.doh_path.clone(),
                doh_http3: tls.doh_http3,
                tls_min_version: tls.min_version.clone(),
                tcp_idle_secs: tls.tcp_idle_secs,
                edns_padding: tls.edns_padding,
                tls_session_resumption: tls.session_resumption,
                doq_zero_rtt: tls.doq_zero_rtt,
                doh_trusted_proxies: tls.doh_trusted_proxies.clone(),
                xot: tls.xot,
                xot_mutual_tls: tls.xot_mutual_tls,
                ddr: tls.ddr,
            },
            hardening: HardeningSettings {
                hide_version: cfg.hardening.hide_version,
                minimal_responses: cfg.hardening.minimal_responses,
                refuse_any: cfg.hardening.refuse_any,
                require_tsig_for_transfer: cfg.hardening.require_tsig_for_transfer,
                max_tcp_connections: cfg.hardening.max_tcp_connections,
            },
            edns: EdnsSettings {
                udp_payload_size: u32::from(cfg.edns.udp_payload_size),
                nsid: cfg.edns.nsid.clone(),
                cookies: cfg.edns.cookies,
                extended_errors: cfg.edns.extended_errors,
                client_subnet: cfg.edns.client_subnet,
            },
            logging: LoggingSettings {
                query_log_level: cfg.telemetry.query_log_level.clone(),
                sample_percent: cfg.telemetry.sample_percent,
                ignore_monitoring: false,
                log_dnssec_failures: false,
                system_log_level: cfg.telemetry.system_log_level.clone(),
                anonymize_ip: false,
                monitoring_names: Vec::new(),
            },
            transfer: TransferSettings {
                ixfr: cfg.transfer.ixfr,
                max_concurrent: cfg.transfer.max_concurrent,
                timeout_secs: cfg.transfer.timeout_secs,
                soa_check_secs: cfg.transfer.soa_check_secs,
                weekly_full_axfr: cfg.transfer.weekly_full_axfr,
                notify: Some(cfg.transfer.notify),
                also_notify: cfg.transfer.also_notify.clone(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_defaults_reach_the_runtime() {
        let cfg: Config =
            toml::from_str(include_str!("../magic-dnsd.example.toml")).expect("valid example");
        install(Runtime::from_config(&cfg));
        let rt = current();
        assert_eq!(rt.edns.udp_payload_size, 1232);
        assert!(rt.edns.extended_errors && rt.hardening.refuse_any && rt.transfer.ixfr);
        assert_eq!(rt.hardening.max_tcp_connections, 512);
        assert_eq!(rt.recursion.prefetch_percent, 90);
        assert_eq!(rt.recursion.cache_max_ttl, 86_400);
        assert_eq!(rt.recursion.address_family, "auto");
        assert_eq!(rt.rrl.window_secs, 15);
        assert_eq!(rt.listen.tls_min_version, "1.2");
        assert_eq!(rt.logging.query_log_level, "all");
        assert_eq!(rt.config_revision, 0);
    }
}
