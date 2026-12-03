import { expect, test } from 'vitest';
import { ipInNetwork } from './cidr';

test('IPv4 address and CIDR', () => {
    expect(ipInNetwork('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInNetwork('11.1.2.3', '10.0.0.0/8')).toBe(false);
    expect(ipInNetwork('192.168.0.5', '192.168.0.5')).toBe(true);
    expect(ipInNetwork('192.168.0.5', '0.0.0.0/0')).toBe(true);
});

test('IPv6, compressed forms and family mismatch', () => {
    expect(ipInNetwork('2001:db8::1', '2001:db8::/32')).toBe(true);
    expect(ipInNetwork('2001:db9::1', '2001:db8::/32')).toBe(false);
    expect(ipInNetwork('::1', '::1/128')).toBe(true);
    expect(ipInNetwork('::ffff:10.0.0.1', '::ffff:10.0.0.0/120')).toBe(true);
    expect(ipInNetwork('10.0.0.1', '::/0')).toBe(false);
    expect(ipInNetwork('10.0.0.1', 'not-a-network')).toBe(false);
});
