//! `gw_v1_node_config.config` (JSON resolved by the Control Plane: global → cluster → node) → `NodeConfig`
//! (docs/16 B3, P3). Keys are the proto field names in `snake_case`; unknown keys are ignored, an absent
//! section stays absent (the node keeps that TOML section), a missing field takes the proto default.

use magic_dns_proto::v1::{
    AclSettings, EdnsSettings, HardeningSettings, ListenSettings, LoggingSettings, NodeConfig,
    RecursionSettings, RrlSettings, TransferSettings, UpstreamDef,
};
use serde_json::{Map, Value};

type Obj = Map<String, Value>;

fn b(o: &Obj, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or_default()
}

fn u64_(o: &Obj, k: &str) -> u64 {
    o.get(k)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or_default()
}

fn u32_(o: &Obj, k: &str) -> u32 {
    u32::try_from(u64_(o, k)).unwrap_or(u32::MAX)
}

fn s(o: &Obj, k: &str) -> String {
    o.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn list(o: &Obj, k: &str) -> Vec<String> {
    o.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Converts the resolved configuration of one node.
#[must_use]
#[allow(clippy::too_many_lines)] // one block per section of the contract
pub fn from_json(revision: u64, config: &Value) -> NodeConfig {
    let section = |k: &str| config.get(k).and_then(Value::as_object);
    NodeConfig {
        revision,
        acl: section("acl").map(|o| AclSettings {
            allow: list(o, "allow"),
            deny: list(o, "deny"),
        }),
        rrl: section("rrl").map(|o| RrlSettings {
            enabled: b(o, "enabled"),
            responses_per_second: u32_(o, "responses_per_second"),
            errors_per_second: u32_(o, "errors_per_second"),
            window_secs: u32_(o, "window_secs"),
            slip: u32_(o, "slip"),
            v4_prefix: u32_(o, "v4_prefix"),
            v6_prefix: u32_(o, "v6_prefix"),
            exempt: list(o, "exempt"),
            log_only: b(o, "log_only"),
        }),
        recursion: section("recursion").map(|o| RecursionSettings {
            enabled: b(o, "enabled"),
            allow: list(o, "allow"),
            mode: s(o, "mode"),
            // Each upstream is `{target, spki_pin}` or just the target text.
            upstreams: o
                .get("upstreams")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|u| match u {
                            Value::String(t) => Some(UpstreamDef {
                                target: t.clone(),
                                spki_pin: String::new(),
                            }),
                            Value::Object(u) => Some(UpstreamDef {
                                target: s(u, "target"),
                                spki_pin: s(u, "spki_pin"),
                            }),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            strict_tls: b(o, "strict_tls"),
            cache_entries: u64_(o, "cache_entries"),
            cache_max_mb: u32_(o, "cache_max_mb"),
            cache_min_ttl: u32_(o, "cache_min_ttl"),
            cache_max_ttl: u32_(o, "cache_max_ttl"),
            negative_ttl_max: u32_(o, "negative_ttl_max"),
            serve_stale: b(o, "serve_stale"),
            serve_stale_secs: u32_(o, "serve_stale_secs"),
            prefetch: b(o, "prefetch"),
            prefetch_percent: u32_(o, "prefetch_percent"),
            dnssec_validation: b(o, "dnssec_validation"),
            negative_trust_anchors: list(o, "negative_trust_anchors"),
            qname_minimization: b(o, "qname_minimization"),
            aggressive_nsec: b(o, "aggressive_nsec"),
            case_randomization: b(o, "case_randomization"),
            max_inflight_per_client: u32_(o, "max_inflight_per_client"),
            dns64_prefix: s(o, "dns64_prefix"),
            rebinding_protection: b(o, "rebinding_protection"),
            address_family: s(o, "address_family"),
        }),
        listen: section("listen").map(|o| ListenSettings {
            dot: list(o, "dot"),
            doh: list(o, "doh"),
            doq: list(o, "doq"),
            doh_path: s(o, "doh_path"),
            doh_http3: b(o, "doh_http3"),
            tls_min_version: s(o, "tls_min_version"),
            tcp_idle_secs: u32_(o, "tcp_idle_secs"),
            edns_padding: b(o, "edns_padding"),
            tls_session_resumption: b(o, "tls_session_resumption"),
            doq_zero_rtt: b(o, "doq_zero_rtt"),
            doh_trusted_proxies: list(o, "doh_trusted_proxies"),
            xot: b(o, "xot"),
            xot_mutual_tls: b(o, "xot_mutual_tls"),
            ddr: b(o, "ddr"),
        }),
        hardening: section("hardening").map(|o| HardeningSettings {
            hide_version: b(o, "hide_version"),
            minimal_responses: b(o, "minimal_responses"),
            refuse_any: b(o, "refuse_any"),
            require_tsig_for_transfer: b(o, "require_tsig_for_transfer"),
            max_tcp_connections: u32_(o, "max_tcp_connections"),
        }),
        edns: section("edns").map(|o| EdnsSettings {
            udp_payload_size: u32_(o, "udp_payload_size"),
            nsid: s(o, "nsid"),
            cookies: b(o, "cookies"),
            extended_errors: b(o, "extended_errors"),
            client_subnet: b(o, "client_subnet"),
        }),
        logging: section("logging").map(|o| LoggingSettings {
            query_log_level: s(o, "query_log_level"),
            sample_percent: u32_(o, "sample_percent"),
            ignore_monitoring: b(o, "ignore_monitoring"),
            log_dnssec_failures: b(o, "log_dnssec_failures"),
            system_log_level: s(o, "system_log_level"),
            anonymize_ip: b(o, "anonymize_ip"),
            monitoring_names: list(o, "monitoring_names"),
        }),
        transfer: section("transfer").map(|o| TransferSettings {
            ixfr: b(o, "ixfr"),
            max_concurrent: u32_(o, "max_concurrent"),
            timeout_secs: u32_(o, "timeout_secs"),
            soa_check_secs: u32_(o, "soa_check_secs"),
            weekly_full_axfr: b(o, "weekly_full_axfr"),
            // Absent (older Control Plane) = on, the node's behaviour before the key existed.
            notify: o.get("notify").and_then(Value::as_bool),
            also_notify: list(o, "also_notify"),
        }),
        // docs/16 C36: transport → certificate id (absent = every transport serves the default).
        tls_certificates: config
            .get("tls_certificates")
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_map_and_absent_ones_stay_absent() {
        let cfg = from_json(
            7,
            &serde_json::json!({
                "acl": {"allow": ["10.0.0.0/8"], "deny": [], "unknown": 1},
                "recursion": {"enabled": true, "mode": "forward_only",
                              "upstreams": ["9.9.9.9", {"target": "tls://1.1.1.1", "spki_pin": "abc="}],
                              "cache_entries": 100_000, "prefetch_percent": "90"},
                "edns": {"udp_payload_size": 1232, "nsid": "{name}"},
                "future_section": {}
            }),
        );
        assert_eq!(cfg.revision, 7);
        assert_eq!(cfg.acl.expect("acl").allow, ["10.0.0.0/8"]);
        let rec = cfg.recursion.expect("recursion");
        assert_eq!(rec.upstreams.len(), 2);
        assert_eq!(rec.upstreams[1].spki_pin, "abc=");
        assert_eq!((rec.cache_entries, rec.prefetch_percent), (100_000, 90));
        assert_eq!(cfg.edns.expect("edns").udp_payload_size, 1232);
        assert!(cfg.rrl.is_none() && cfg.listen.is_none() && cfg.transfer.is_none());
    }
}
