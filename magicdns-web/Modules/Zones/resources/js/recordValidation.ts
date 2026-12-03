// Client-side pre-check only (instant feedback); the server's RfcRecordValidator is authoritative.

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const HOSTNAME = /^(?=.{1,253}\.?$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*\.?$/i;

function isIpv6(value: string): boolean {
    try {
        // URL parsing validates IPv6 literals without a hand-written regex.
        return value.includes(':') && new URL(`http://[${value}]/`).hostname.length > 2;
    } catch {
        return false;
    }
}

export function isValidContent(type: string, content: string): boolean {
    const value = content.trim();
    switch (type) {
        case 'A':
            return IPV4.test(value);
        case 'AAAA':
            return isIpv6(value);
        case 'CNAME':
        case 'NS':
        case 'MX':
        case 'PTR':
        case 'ALIAS':
            return HOSTNAME.test(value);
        case 'TXT':
            return value.length > 0 && value.length <= 4096;
        default:
            return value.length > 0;
    }
}

/** "www.example.com." in zone "example.com." → "www"; apex → "@". */
export function relativeName(name: string, zone: string): string {
    if (name === zone) return '@';
    return name.endsWith(`.${zone}`) ? name.slice(0, -(zone.length + 1)) : name;
}

/** SRV content without the priority column: "weight port target". */
export interface SrvParts {
    weight: number | null;
    port: number | null;
    target: string;
}
/** CAA content: "flags tag "value"". */
export interface CaaParts {
    flags: number;
    tag: string;
    value: string;
}

export const srvContent = (p: SrvParts): string => `${p.weight ?? ''} ${p.port ?? ''} ${p.target.trim()}`.trim();
export const caaContent = (p: CaaParts): string => `${p.flags} ${p.tag} "${p.value.replaceAll('"', '')}"`;

export function parseSrv(content: string): SrvParts {
    const [weight, port, target = ''] = content.trim().split(/\s+/);
    const num = (v?: string) => (v && /^\d+$/.test(v) ? Number(v) : null);
    return { weight: num(weight), port: num(port), target };
}

export function parseCaa(content: string): CaaParts {
    const match = /^(\d+)\s+(\S+)\s+"?(.*?)"?$/.exec(content.trim());
    return match ? { flags: Number(match[1]), tag: match[2], value: match[3] } : { flags: 0, tag: 'issue', value: '' };
}

/** Owner name for the zone file: "@"/"" = apex, relative names get the zone appended, absolute names stay. */
export function ownerName(name: string, zone: string): string {
    const n = name.trim();
    if (n === '' || n === '@') return zone;
    return n.endsWith('.') ? n : `${n}.${zone}`;
}

/** Zone-file line of a record (record modal preview, M-REG). */
export const zoneFileLine = (r: { name: string; type: string; ttl: number | string; priority: number | null; content: string }, zone: string): string =>
    [ownerName(r.name, zone), r.ttl, 'IN', r.type, ...(hasPriority(r.type) && r.priority !== null ? [r.priority] : []), r.content.trim()].join(' ');

/** Types with the `priority` column (docs/14 §3). */
export const hasPriority = (type: string): boolean => type === 'MX' || type === 'SRV';

/** Content example per type, in the presentation format of docs/14 §3. */
export const contentHints: Record<string, string> = {
    A: '192.0.2.10',
    AAAA: '2001:db8::10',
    CNAME: 'target.example.com.',
    NS: 'ns1.example.com.',
    MX: 'mail.example.com.',
    TXT: 'v=spf1 -all',
    SRV: '10 5060 sip.example.com.',
    CAA: '0 issue "letsencrypt.org"',
    PTR: 'host.example.com.',
    NAPTR: '100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!" .',
    DS: '12345 13 2 9F86D081884C7D65…',
    DNSKEY: '257 3 13 base64…',
    TLSA: '3 1 1 0F1E2D…',
    SSHFP: '4 2 9A8B7C…',
    SVCB: '1 svc.example.com. alpn=h2 port=8443',
    HTTPS: '1 . alpn=h3,h2 ipv4hint=192.0.2.10',
    ALIAS: 'lb.cdn.example.net.',
};
