/** Translation keys of the zone types (pass through `$t`). `master` = native zone with transfer on (Q1). */
export const zoneTypeLabels: Record<string, string> = {
    native: 'Native',
    master: 'Primary (with transfer)',
    slave: 'Secondary',
    forward: 'Forward',
    stub: 'Stub',
};

/** Types offered when creating a zone, in the order of the select. */
export const creatableTypes = ['native', 'master', 'slave', 'forward', 'stub'];

/** Type shown for a zone row: a native zone with transfer on reads as "Primary (with transfer)". */
export const displayType = (zone: { type: string; transfer_enabled?: boolean }): string =>
    zone.type === 'native' && zone.transfer_enabled ? 'master' : zone.type;

/** Body key holding the destinations of a forward/stub/slave zone (docs/09, docs/12 §4). */
export const destinationsField = (type: string): 'forwarders' | 'masters' => (type === 'stub' || type === 'slave' ? 'masters' : 'forwarders');

/** One destination per line; blank lines ignored. */
export const parseDestinations = (text: string): string[] =>
    text
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean);

/** Errors for the list itself and for each entry (`forwarders`, `forwarders.0`, …). */
export const destinationErrors = (errors: Record<string, string | undefined>, field: string): string[] =>
    Object.entries(errors)
        .filter(([key, message]) => message && (key === field || key.startsWith(`${field}.`)))
        .map(([, message]) => message as string);

/** Sync dot of the "N/M nodes" column: all target nodes on the latest serial = ok. */
export const syncTone = (synced: number, total: number): 'ok' | 'lagging' | 'failed' | 'none' =>
    total <= 0 ? 'none' : synced >= total ? 'ok' : synced <= 0 ? 'failed' : 'lagging';
