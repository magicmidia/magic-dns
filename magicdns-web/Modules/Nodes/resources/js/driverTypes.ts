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

/** Profile form data: blanks stand for null, `monitoring_enabled` false sends `monitoring: null`. */
export interface NodeProfileData {
    label: string;
    location: string;
    environment: string;
    ipv4: string;
    ipv6: string;
    monitoring_enabled: boolean;
    monitoring: MonitoringSettings;
}

export const profileData = (identity: Partial<Record<'label' | 'location' | 'environment' | 'ipv4' | 'ipv6', string | null>> = {}, monitoring: MonitoringSettings | null = null): NodeProfileData => ({
    label: identity.label ?? '',
    location: identity.location ?? '',
    environment: identity.environment ?? '',
    ipv4: identity.ipv4 ?? '',
    ipv6: identity.ipv6 ?? '',
    monitoring_enabled: monitoring !== null,
    monitoring: { ...MONITORING_DEFAULTS, ...(monitoring ?? {}) },
});

export const profilePayload = ({ monitoring_enabled, monitoring, ...identity }: NodeProfileData) => ({
    ...Object.fromEntries(Object.entries(identity).map(([key, value]) => [key, value.trim() || null])),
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
