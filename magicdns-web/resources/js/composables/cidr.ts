/** IPv4/IPv6 address → [bits, width] as a BigInt; null when not an address. */
function parse(address: string): [bigint, number] | null {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(address)) {
        const parts = address.split('.').map(Number);
        return parts.some((p) => p > 255) ? null : [parts.reduce((acc, p) => (acc << 8n) + BigInt(p), 0n), 32];
    }
    if (!address.includes(':') || !/^[0-9a-f:.]+$/i.test(address)) return null;
    // Embedded IPv4 tail (::ffff:10.0.0.1) → two hextets.
    const v4 = address.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (v4) {
        const bits = parse(v4[1]);
        if (!bits) return null;
        address = address.slice(0, -v4[1].length) + `${(bits[0] >> 16n).toString(16)}:${(bits[0] & 0xffffn).toString(16)}`;
    }
    const halves = address.split('::');
    if (halves.length > 2) return null;
    const head = halves[0] ? halves[0].split(':') : [];
    const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - head.length - tail.length;
    if ((halves.length === 1 && missing !== 0) || missing < 0) return null;
    const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
    if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
    return [groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n), 128];
}

/** True when `ip` is the address or inside the CIDR `entry` (same family only). */
export function ipInNetwork(ip: string, entry: string): boolean {
    const [network, prefixText] = entry.trim().split('/');
    const address = parse(ip.trim());
    const base = parse(network);
    if (!address || !base || address[1] !== base[1]) return false;
    const width = base[1];
    const prefix = prefixText === undefined ? width : Number(prefixText);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > width) return false;
    const shift = BigInt(width - prefix);
    return address[0] >> shift === base[0] >> shift;
}
