import { trans } from 'laravel-vue-i18n';

export interface QueryLogRow {
    logged_at: string;
    node_id: string;
    node: string;
    client_ip: string | null;
    qname: string;
    qtype: string;
    rcode: string;
    protocol: string;
    source: string;
    latency_us: number;
    matched_rule: string | null;
    flags: number;
}

export interface IncidentEvent {
    id: string;
    type: string;
    message: string | null;
    user: string | null;
    created_at: string;
}

export interface IncidentRow {
    id: string;
    severity: 'info' | 'warn' | 'crit';
    category: string;
    title: string;
    details: string | null;
    status: 'open' | 'acknowledged' | 'resolved';
    node: { id: string; name: string | null } | null;
    zone: { id: string; name: string | null } | null;
    occurrences: number;
    created_at: string;
    last_seen_at: string;
    ack_at: string | null;
    resolved_at: string | null;
    trace_logs?: string | null;
    events?: IncidentEvent[];
}

export const severityBadge: Record<string, string> = { crit: 'badge-error', warn: 'badge-warning', info: 'badge-info' };
export const statusBadge: Record<string, string> = { open: 'badge-error', acknowledged: 'badge-warning', resolved: 'badge-success' };

export const categoryLabels: Record<string, string> = {
    heartbeat_lost: 'Heartbeat lost',
    sync_failed: 'Sync failed',
    anomaly_nxdomain: 'NXDOMAIN anomaly (DGA)',
    anomaly_tunneling: 'DNS tunneling',
    anomaly_burst: 'Query burst',
    blocklist_failed: 'Blocklist failed',
    driver_sync: 'Driver sync failed',
};

/** "há 4m" / "4m ago". */
export const relativeTime = (iso: string, now = Date.now()): string => {
    const seconds = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
    if (seconds < 60) return trans(':n s ago', { n: String(seconds) });
    if (seconds < 3600) return trans(':n min ago', { n: String(Math.floor(seconds / 60)) });
    if (seconds < 86400) return trans(':n h ago', { n: String(Math.floor(seconds / 3600)) });
    return trans(':n d ago', { n: String(Math.floor(seconds / 86400)) });
};

export const formatLatency = (us: number): string => (us < 1000 ? `${us} µs` : us < 1_000_000 ? `${(us / 1000).toFixed(1)} ms` : `${(us / 1_000_000).toFixed(2)} s`);

/** HH:MM:SS.mmm in the browser's time zone. */
export const formatClock = (iso: string): string => {
    const d = new Date(iso);
    return `${d.toLocaleTimeString([], { hour12: false })}.${String(d.getMilliseconds()).padStart(3, '0')}`;
};

/** Query names are stored as FQDNs with the trailing dot; filters and rules take the bare name. */
export const bareName = (qname: string): string => qname.replace(/\.$/, '');
