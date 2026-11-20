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
