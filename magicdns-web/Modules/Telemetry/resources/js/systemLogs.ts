/** One `system_logs` row as SystemLogController sends it (docs/16 C24). */
export interface SystemLogRow {
    logged_at: string;
    source: string;
    node_id: string | null;
    /** Node name (null for the panel's own sources). */
    node: string | null;
    level: string;
    target: string;
    message: string;
    fields: Record<string, unknown> | unknown[] | null;
}

export type SystemLogFilters = Partial<{ sources: string[]; levels: string[]; q: string; regex: boolean | string; from: string; to: string }>;

const rowKey = (r: SystemLogRow) => `${r.logged_at}|${r.source}|${r.node_id ?? ''}|${r.target}|${r.message}`;

/**
 * Live buffer: appends rows that arrived (oldest first), drops the ones already shown (fetches look back a few
 * seconds because node logs arrive in batches) and keeps only the newest `size`.
 */
export function appendRows(buffer: SystemLogRow[], incoming: SystemLogRow[], size: number): SystemLogRow[] {
    const seen = new Set(buffer.map(rowKey));
    const fresh = incoming.filter((r) => !seen.has(rowKey(r)));
    return fresh.length ? [...buffer, ...fresh].slice(-size) : buffer;
}

/** Same text as the `.log` export: `2026-12-02T10:00:00.123456Z ERROR [node/ns1] sync: message {"k":"v"}`. */
export const formatLine = (r: SystemLogRow): string =>
    `${r.logged_at} ${r.level.padEnd(6)} [${r.source}${r.node_id ? `/${r.node ?? r.node_id}` : ''}] ${r.target}: ${r.message.replace(/\r/g, '').replace(/\n/g, '\\n')}${
        r.fields ? ` ${JSON.stringify(r.fields)}` : ''
    }`;

/** Query string with Laravel array keys (`sources[]=app&levels[]=ERROR`); empty values are left out. */
export function toQuery(filters: SystemLogFilters, extra: Record<string, string> = {}): string {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
        if (Array.isArray(value)) value.forEach((v) => query.append(`${key}[]`, v));
        else if (value === true || value === '1' || value === 'true') query.append(key, '1');
        else if (typeof value === 'string' && value !== '' && value !== 'false' && value !== '0') query.append(key, value);
    }
    for (const [key, value] of Object.entries(extra)) query.append(key, value);
    return query.toString();
}
