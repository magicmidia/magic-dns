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
