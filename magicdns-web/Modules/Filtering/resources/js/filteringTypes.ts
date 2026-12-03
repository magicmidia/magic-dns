export interface BlocklistRow {
    id: string;
    name: string;
    /** C37: 'axfr' lists are RPZ zones transferred from axfr_server (format rpz). */
    source: 'url' | 'axfr';
    source_url: string | null;
    axfr_server: string | null;
    axfr_zone: string | null;
    axfr_tsig_key_id: string | null;
    /** Overrides the policies' block mode for this list (null = policy). */
    action: string | null;
    format: string;
    enabled: boolean;
    rules_count: number;
    sha256: string | null;
    refresh_interval_minutes: number;
    last_fetched_at: string | null;
    last_error: string | null;
    catalog_key: string | null;
}

export type DayKey = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';
export type TimeWindow = [string, string];

export interface Schedule {
    timezone: string;
    days: Partial<Record<DayKey, TimeWindow[]>>;
}

export interface PolicyRow {
    id: string;
    name: string;
    priority: number;
    target_cidrs_v4: string[];
    target_cidrs_v6: string[];
    target_macs: string[];
    target_client_ids: string[];
    block_mode: string;
    custom_block_ipv4: string | null;
    custom_block_ipv6: string | null;
    safe_search_enabled: boolean;
    blocked_services: string[];
    blocklist_ids: string[];
    schedule: Schedule | null;
    enabled: boolean;
    log_mode: string;
}

export interface RuleRow {
    id: string;
    policy_id: string | null;
    action: 'allow' | 'deny';
    match_type: 'exact' | 'wildcard' | 'regex';
    pattern: string;
    comment: string | null;
    enabled: boolean;
}

export interface CatalogEntry {
    key: string;
    name: string;
    format: string;
    source_url: string;
    added: boolean;
}

export interface Simulation {
    action: 'pass' | 'block' | 'rewrite';
    policy: { id: string; name: string } | null;
    source: {
        kind: 'rule' | 'blocklist' | 'rewrite' | 'none';
        detail: string | null;
        blocklist?: { id: string; name: string };
        /** C37: action of the deciding list (null = the policy's block mode). */
        list_action?: string | null;
    };
    block_mode: string | null;
    /** A log_only list matched (it does not change the answer). */
    log_only: boolean;
}

export const DAYS: DayKey[] = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

export const blockModeLabels: Record<string, string> = {
    zero_ip: '0.0.0.0 / ::',
    nxdomain: 'NXDOMAIN',
    refused: 'REFUSED',
    custom_ip: 'Custom IP (sinkhole)',
    nodata: 'NODATA',
};

/** Per-list action of a blocklist (C37). */
export const blocklistActionLabels: Record<string, string> = {
    nxdomain: 'NXDOMAIN',
    nodata: 'NODATA',
    redirect: 'Redirect',
    log_only: 'Log only',
};

export const logModeLabels: Record<string, string> = {
    full: 'Full client IP',
    truncate: 'Truncated client IP (/24, /48)',
    none: 'Do not log the client IP',
};

/** Textarea "one per line" → trimmed, non-empty lines. */
export const lines = (text: string): string[] =>
    text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);

/** Field errors of an array input may come keyed as `field` or `field.N`. */
export const fieldError = (errors: Record<string, string | undefined>, field: string): string | undefined =>
    errors[field] ?? Object.entries(errors).find(([key]) => key.startsWith(`${field}.`))?.[1];
