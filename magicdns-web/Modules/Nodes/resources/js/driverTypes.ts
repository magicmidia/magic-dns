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
