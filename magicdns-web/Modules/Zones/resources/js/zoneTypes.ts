/** Translation keys of the zone types (pass through `$t`). */
export const zoneTypeLabels: Record<string, string> = {
    native: 'Native',
    master: 'Master',
    slave: 'Slave',
    forward: 'Forward',
    stub: 'Stub',
};

/** Body key holding the destinations of a forward/stub zone (docs/09). */
export const destinationsField = (type: string): 'forwarders' | 'masters' => (type === 'stub' ? 'masters' : 'forwarders');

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
