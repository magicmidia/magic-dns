/**
 * Global node-config sections (docs/16 C6, `PUT /settings/node-config/{section}` with `{scope: 'global', config}`).
 * A section is sent whole, so a section never set globally (null) starts from the magic-dnsd defaults
 * (magicdns-server/src/config.rs). Validation errors come back as `config.<field>`.
 */
// `any` values: Inertia's useForm rejects `unknown` (FormDataType); sections are validated server-side.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type NodeSection = Record<string, any>;

export const NODE_DEFAULTS: Record<string, NodeSection> = {
    acl: { allow: [], deny: [] },
    rrl: { enabled: false, responses_per_second: 0, errors_per_second: 0, window_secs: 15, slip: 2, v4_prefix: 24, v6_prefix: 56, exempt: [], log_only: false },
    recursion: {
        enabled: true, allow: ['127.0.0.0/8', '::1/128'], mode: 'recursive', upstreams: [], strict_tls: false, cache_entries: 200000, cache_max_mb: 0,
        cache_min_ttl: 0, cache_max_ttl: 86400, negative_ttl_max: 3600, serve_stale: true, serve_stale_secs: 86400, prefetch: true,
        prefetch_percent: 90, dnssec_validation: true, negative_trust_anchors: [], qname_minimization: true, aggressive_nsec: false,
        case_randomization: false, max_inflight_per_client: 100, dns64_prefix: '', rebinding_protection: false, address_family: 'auto',
    },
    listen: {
        dot: [], doh: [], doq: [], doh_path: '/dns-query', doh_http3: true, tls_min_version: '1.2', tcp_idle_secs: 30, edns_padding: true,
        tls_session_resumption: true, doq_zero_rtt: false, doh_trusted_proxies: [], xot: false, xot_mutual_tls: false, ddr: false,
    },
    hardening: { hide_version: true, minimal_responses: true, refuse_any: true, require_tsig_for_transfer: false, max_tcp_connections: 512 },
    edns: { udp_payload_size: 1232, nsid: '', cookies: false, extended_errors: true, client_subnet: false },
    logging: { query_log_level: 'all', sample_percent: 100, ignore_monitoring: false, log_dnssec_failures: true, system_log_level: 'info', anonymize_ip: false },
    transfer: { ixfr: true, max_concurrent: 10, timeout_secs: 120, soa_check_secs: 60, weekly_full_axfr: false, notify: true, also_notify: [] },
};

/** Section value for a form: the saved config over the defaults (a deep copy, safe to edit; props may be proxies). */
export const nodeSection = <T = NodeSection>(section: string, config: NodeSection | null | undefined): T =>
    JSON.parse(JSON.stringify({ ...NODE_DEFAULTS[section], ...(config ?? {}) }));

/** Config of a section at a scope (`global`, `cluster:<id>`, `node:<id>`); null = not set at that scope. */
export async function fetchNodeSection(section: string, scope = 'global'): Promise<NodeSection | null> {
    const response = await fetch(`/settings/node-config/${section}?scope=${encodeURIComponent(scope)}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
    if (!response.ok) throw new Error(String(response.status));
    return ((await response.json()) as { data: { config: NodeSection | null } }).data.config;
}

/** Lines of a textarea ↔ list fields (CIDRs, endpoints). */
export const toLines = (list: unknown): string => (Array.isArray(list) ? list.join('\n') : '');
export const fromLines = (text: string): string[] =>
    text
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);

/** A magic-dnsd node of the scope selector (`GET /settings/node-config`). */
export type ScopeNode = { id: string; name: string; cluster_id: string | null; state: string };

/** How many nodes the scope reaches, per configuration state (applied / pending / local). */
export function scopeStates(nodes: ScopeNode[], scope: string): Record<string, number> {
    const [type, id] = scope.split(':');
    const counts: Record<string, number> = {};
    for (const node of nodes) {
        if ((type === 'cluster' && node.cluster_id !== id) || (type === 'node' && node.id !== id)) continue;
        counts[node.state] = (counts[node.state] ?? 0) + 1;
    }
    return counts;
}
