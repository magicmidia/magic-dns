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

/** Heartbeat metrics of a magic-dnsd node (C11, `nodes.metrics`); every field optional. */
export interface NodeMetrics {
    cpu_percent?: number | null;
    rss_bytes?: number | null;
    qps?: number | null;
    sockets?: number | null;
    latency_p50_us?: number | null;
    latency_p99_us?: number | null;
    uptime_seconds?: number | null;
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

/** "3d 4h", "2h 05m", "45s". */
export const formatUptime = (seconds: number | null | undefined): string => {
    if (seconds == null) return '—';
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d}d ${h}h`;
    if (h) return `${h}h ${String(m).padStart(2, '0')}m`;
    return m ? `${m}m` : `${Math.floor(seconds)}s`;
};
