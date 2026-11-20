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
