import { trans } from 'laravel-vue-i18n';
import {
    Activity, BadgeAlert, CircleAlert, CloudOff, Database, FileKey2, FileWarning, HeartPulse, KeyRound, ListX, LockKeyhole, Plug, RefreshCwOff, Settings2, Waves,
    type LucideIcon,
} from 'lucide-vue-next';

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
    /** C10: answer RRs as presentation text ("203.0.113.10", "mail.example. 10 MX"…); null/[] = not recorded. */
    answers?: string[] | null;
    /** Extended DNS Error (RFC 8914) the node attached, if any. */
    ede_code?: number | null;
    /** Filtering policy that acted on the query, when the backend resolves it. */
    policy?: string | null;
}

/** RFC 8914 / IANA Extended DNS Error codes (protocol names, kept in English like RCODEs). */
export const edeNames: Record<number, string> = {
    0: 'Other Error',
    1: 'Unsupported DNSKEY Algorithm',
    2: 'Unsupported DS Digest Type',
    3: 'Stale Answer',
    4: 'Forged Answer',
    5: 'DNSSEC Indeterminate',
    6: 'DNSSEC Bogus',
    7: 'Signature Expired',
    8: 'Signature Not Yet Valid',
    9: 'DNSKEY Missing',
    10: 'RRSIGs Missing',
    11: 'No Zone Key Bit Set',
    12: 'NSEC Missing',
    13: 'Cached Error',
    14: 'Not Ready',
    15: 'Blocked',
    16: 'Censored',
    17: 'Filtered',
    18: 'Prohibited',
    19: 'Stale NXDomain Answer',
    20: 'Not Authoritative',
    21: 'Not Supported',
    22: 'No Reachable Authority',
    23: 'Network Error',
    24: 'Invalid Data',
    25: 'Signature Expired before Valid',
    26: 'Too Early',
    27: 'Unsupported NSEC3 Iterations Value',
    28: 'Unable to conform to policy',
    29: 'Synthesized',
};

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
    /** C11: what the alert is about (upstream address, certificate, key…), from the fingerprint kind:node:subject. */
    subject?: string | null;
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
    upstream_down: 'Upstream down',
    cache_exhausted: 'Cache exhausted',
    tls_cert_expiring: 'TLS certificate expiring',
    dnssec_key_expiring: 'DNSSEC key expiring',
    dnssec_resign_late: 'DNSSEC re-signing late',
    tsig_rotation_due: 'TSIG rotation due',
    config_rejected: 'Node configuration rejected',
};


const categoryIcons: Record<string, LucideIcon> = {
    heartbeat_lost: HeartPulse,
    sync_failed: RefreshCwOff,
    anomaly_nxdomain: BadgeAlert,
    anomaly_tunneling: Waves,
    anomaly_burst: Activity,
    blocklist_failed: ListX,
    driver_sync: Plug,
    upstream_down: CloudOff,
    cache_exhausted: Database,
    tls_cert_expiring: LockKeyhole,
    dnssec_key_expiring: FileKey2,
    dnssec_resign_late: FileWarning,
    tsig_rotation_due: KeyRound,
    config_rejected: Settings2,
};
export const categoryIcon = (category: string): LucideIcon => categoryIcons[category] ?? CircleAlert;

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
