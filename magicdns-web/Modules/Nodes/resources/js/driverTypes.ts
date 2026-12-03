import { nodeSection, type NodeSection } from '@/composables/nodeConfig';

/** Capability flags of a driver (docs/13 §1). The UI shows/hides actions by capability, never by driver_type. */
export const capabilityKeys = [
    'zones',
    'dnssec',
    'forward_zones',
    'import_zones',
    'filtering_lists',
    'filtering_rules',
    'filtering_clients',
    'safe_search',
    'rewrites',
    'health',
    'cache_flush',
    'query_logs',
] as const;

export type CapabilityKey = (typeof capabilityKeys)[number];
export type Capabilities = Partial<Record<CapabilityKey, boolean>>;

export interface CredentialField {
    name: string;
    type: 'text' | 'password' | 'url' | 'textarea' | 'select' | 'number' | 'checkbox';
    label: string;
    required: boolean;
    help: string | null;
    options: { value: string; label: string }[];
    default: string | number | boolean | null;
    placeholder: string | null;
}

/** Same as UpdateExternalNodeAction::SECRET_TYPES: never prefilled, blank on edit = keep the stored value. */
export const isSecretField = (field: Pick<CredentialField, 'type'>): boolean => field.type === 'password' || field.type === 'textarea';

export interface DriverEntry {
    key: string;
    available: boolean;
    native: boolean;
    capabilities: Capabilities | null;
    fields: CredentialField[];
}

export interface DriverTest {
    node_id: string;
    ok: boolean;
    version: string | null;
    message: string;
    latency_ms: number | null;
    capabilities: Capabilities;
}

export interface LinkableZone {
    id: string;
    name: string;
    type: string;
}

export const syncModes = ['managed', 'import_only', 'monitor_only'] as const;

/** Same rule as DriverManager::supportsZoneType (the server re-checks the engine's interfaces). */
export const canLink = (caps: Capabilities, zoneType: string): boolean =>
    zoneType === 'native' ? Boolean(caps.zones || caps.rewrites) : ['forward', 'stub'].includes(zoneType) && Boolean(caps.forward_zones);

export const canLinkAny = (caps: Capabilities): boolean => Boolean(caps.zones || caps.rewrites || caps.forward_zones);

/** Server roles of the M-SRV filters, derived from capabilities (never from driver_type). */
export const serverRoles = ['authoritative', 'recursive', 'filter'] as const;
export type ServerRole = (typeof serverRoles)[number];
export const hasRole = (caps: Capabilities, role: ServerRole): boolean =>
    role === 'authoritative' ? Boolean(caps.zones) : role === 'recursive' ? Boolean(caps.forward_zones) : Boolean(caps.filtering_lists || caps.filtering_rules || caps.filtering_clients);

/** Server profile (PUT /nodes/{id}/profile, docs/16 C32): identification + monitoring (null = monitoring off). */
export interface MonitoringSettings {
    interval_seconds: number;
    timeout_ms: number;
    test_query: string | null;
    lag_threshold_seconds: number;
    alert: boolean;
    withdraw_ns: boolean;
}
export const MONITORING_DEFAULTS: MonitoringSettings = { interval_seconds: 60, timeout_ms: 2000, test_query: null, lag_threshold_seconds: 300, alert: true, withdraw_ns: false };
export const ENVIRONMENTS = ['production', 'staging', 'development', 'lab'] as const;

/** Roles declared on the server form (Node::SERVER_ROLES); none declared = derived from capabilities (`hasRole`). */
export const declaredRoles = ['authoritative_primary', 'authoritative_secondary', 'recursive', 'filter'] as const;
export const isAuthoritative = (roles: string[]): boolean => roles.some((r) => r.startsWith('authoritative'));

/** Steps Transferência / Resolução / Protocolos of the server form as declared (`nodes.service`). Empty list = off. */
export interface ServiceProfile {
    transfer: { tsig_key: string; ixfr: boolean; allow_transfer: string[]; also_notify: string[]; notify: boolean; xot: boolean };
    resolution: { internal_zones: string[]; upstreams: string[]; allow: string[]; dnssec_validation: boolean; qname_minimization: boolean };
    protocols: { dns: boolean; dot: string[]; doh: string[]; doq: string[] };
}
export const SERVICE_DEFAULTS: ServiceProfile = {
    transfer: { tsig_key: '', ixfr: true, allow_transfer: [], also_notify: [], notify: true, xot: false },
    resolution: { internal_zones: [], upstreams: [], allow: [], dnssec_validation: true, qname_minimization: true },
    protocols: { dns: true, dot: [], doh: [], doq: [] },
};

/** Resolved node-config sections of a magic-dnsd node (null = left to its TOML). */
export interface NodeSections {
    transfer: NodeSection | null;
    recursion: NodeSection | null;
    listen: NodeSection | null;
}

/** Form value: defaults < declared (`stored`) < on magic-dnsd, the node's resolved config for the fields it applies. */
export const serviceData = (stored: Partial<ServiceProfile> | null, sections: NodeSections | null = null): ServiceProfile => {
    const out: ServiceProfile = JSON.parse(JSON.stringify(SERVICE_DEFAULTS));
    Object.assign(out.transfer, stored?.transfer);
    Object.assign(out.resolution, stored?.resolution);
    Object.assign(out.protocols, stored?.protocols);
    if (sections) {
        const t = nodeSection('transfer', sections.transfer), r = nodeSection('recursion', sections.recursion), l = nodeSection('listen', sections.listen);
        Object.assign(out.transfer, { ixfr: t.ixfr, notify: t.notify, also_notify: t.also_notify, xot: l.xot });
        Object.assign(out.resolution, {
            upstreams: r.upstreams.map((u: { target: string }) => u.target), allow: r.allow,
            dnssec_validation: r.dnssec_validation, qname_minimization: r.qname_minimization,
        });
        Object.assign(out.protocols, { dns: true, dot: l.dot, doh: l.doh, doq: l.doq });
    }
    return out;
};

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * magic-dnsd: the node-scope sections (whole) whose applied fields the form changed vs. `initial`. An unchanged section
 * is not sent, so saving the form never pins a section the node inherits from its cluster or the global scope.
 */
export const configFromService = (edited: ServiceProfile, initial: ServiceProfile, sections: NodeSections, recursive?: boolean): Record<string, NodeSection> => {
    const out: Record<string, NodeSection> = {};
    const xfr = (s: ServiceProfile) => [s.transfer.ixfr, s.transfer.notify, s.transfer.also_notify];
    const res = (s: ServiceProfile) => [s.resolution.upstreams, s.resolution.allow, s.resolution.dnssec_validation, s.resolution.qname_minimization];
    const lst = (s: ServiceProfile) => [s.protocols.dot, s.protocols.doh, s.protocols.doq, s.transfer.xot];
    const { transfer: t, resolution: r, protocols: p } = edited;
    if (!same(xfr(edited), xfr(initial))) {
        out.transfer = { ...nodeSection('transfer', sections.transfer), ixfr: t.ixfr, notify: t.notify, also_notify: t.also_notify };
    }
    // `recursive` = the recursive role was added (true) or removed (false): recursion.enabled follows it.
    if (!same(res(edited), res(initial)) || recursive !== undefined) {
        const current = nodeSection('recursion', sections.recursion);
        // Upstreams are edited as targets: keep the SPKI pin of a target that stays.
        const pins: Record<string, string> = Object.fromEntries(current.upstreams.map((u: { target: string; spki_pin: string }) => [u.target, u.spki_pin]));
        out.recursion = {
            ...current, upstreams: r.upstreams.map((target) => ({ target, spki_pin: pins[target] ?? '' })), allow: r.allow,
            dnssec_validation: r.dnssec_validation, qname_minimization: r.qname_minimization,
            ...(recursive === undefined ? {} : { enabled: recursive }),
        };
    }
    if (!same(lst(edited), lst(initial))) {
        out.listen = { ...nodeSection('listen', sections.listen), dot: p.dot, doh: p.doh, doq: p.doq, xot: t.xot };
    }
    return out;
};

/** Profile form data: blanks stand for null, `monitoring_enabled` false sends `monitoring: null`. */
export interface NodeProfileData {
    label: string;
    location: string;
    environment: string;
    ipv4: string;
    ipv6: string;
    server_roles: string[];
    service: ServiceProfile;
    monitoring_enabled: boolean;
    monitoring: MonitoringSettings;
}

export const profileData = (
    identity: Partial<Record<'label' | 'location' | 'environment' | 'ipv4' | 'ipv6', string | null>> = {},
    monitoring: MonitoringSettings | null = null,
    roles: string[] | null = null,
    service: ServiceProfile = serviceData(null),
): NodeProfileData => ({
    label: identity.label ?? '',
    location: identity.location ?? '',
    environment: identity.environment ?? '',
    ipv4: identity.ipv4 ?? '',
    ipv6: identity.ipv6 ?? '',
    server_roles: [...(roles ?? [])],
    service,
    monitoring_enabled: monitoring !== null,
    monitoring: { ...MONITORING_DEFAULTS, ...(monitoring ?? {}) },
});

export const profilePayload = ({ monitoring_enabled, monitoring, server_roles, service, ...identity }: NodeProfileData) => ({
    ...Object.fromEntries(Object.entries(identity).map(([key, value]) => [key, value.trim() || null])),
    server_roles: server_roles.length ? server_roles : null,
    service,
    monitoring: monitoring_enabled ? { ...monitoring, test_query: monitoring.test_query?.trim() || null } : null,
});


/** Heartbeat metrics of a magic-dnsd node (C11, `nodes.metrics` = proto NodeMetrics); fields absent on older daemons. */
export interface NodeMetrics {
    cpu_percent?: number;
    rss_bytes?: number;
    open_sockets?: number;
    qps?: number;
    qps_ipv4?: number;
    qps_ipv6?: number;
    latency_p50_us?: number;
    latency_p99_us?: number;
    drop_percent?: number;
    io_backend?: string;
    cache_capacity?: number;
    blocked_percent?: number;
    uptime_secs?: number;
}

/** Alert raised locally by the daemon (proto NodeAlert). */
export interface NodeAlert {
    kind: string;
    severity: 'info' | 'warn' | 'crit' | string;
    subject: string;
    message: string;
    since_unix: number;
}

/** Node::configSummary (C6). `not_applicable` = external engine. */
export interface NodeConfigSummary {
    revision: number;
    applied_revision: number;
    state: 'applied' | 'pending' | 'local' | 'not_applicable';
}

/** `nodes.filter_sync`: last bundle sync of an external driver (C13). */
export interface FilterSync {
    revision: number | null;
    synced_at: string;
    ok: boolean;
    message: string | null;
    warnings: string[];
}

/** Translation keys of the node configuration state (C6). */
export const configStateLabels: Record<string, string> = {
    applied: 'Applied',
    pending: 'Pending',
    local: 'Managed locally',
};

/** Daemon/engine uptime in the largest two units (`3d 4h`, `5h 12m`, `7m`). */
export const formatUptime = (secs: number | null | undefined): string => {
    if (secs == null) return '—';
    const d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600), m = Math.floor((secs % 3600) / 60);
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
};

export const formatBytes = (bytes: number | null | undefined): string => {
    if (bytes == null) return '—';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
        value /= 1024;
        unit++;
    }
    return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`;
};
