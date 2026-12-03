import { expect, test } from 'vitest';
import { caaContent, parseCaa, parseSrv, srvContent, zoneFileLine } from './recordValidation';

test('zone-file line: apex, relative and absolute owners; priority only on MX/SRV', () => {
    const zone = 'example.com.';
    expect(zoneFileLine({ name: '@', type: 'A', ttl: 300, priority: null, content: '192.0.2.1' }, zone)).toBe('example.com. 300 IN A 192.0.2.1');
    expect(zoneFileLine({ name: 'mail', type: 'MX', ttl: 3600, priority: 10, content: 'mx.example.com.' }, zone)).toBe('mail.example.com. 3600 IN MX 10 mx.example.com.');
    expect(zoneFileLine({ name: 'host.other.net.', type: 'TXT', ttl: 60, priority: 5, content: '"x"' }, zone)).toBe('host.other.net. 60 IN TXT "x"');
});

test('SRV and CAA fields round-trip through the content', () => {
    const srv = { weight: 5, port: 5060, target: 'sip.example.com.' };
    expect(srvContent(srv)).toBe('5 5060 sip.example.com.');
    expect(parseSrv(srvContent(srv))).toEqual(srv);

    expect(caaContent({ flags: 0, tag: 'issue', value: 'letsencrypt.org' })).toBe('0 issue "letsencrypt.org"');
    expect(parseCaa('128 iodef "mailto:sec@example.com"')).toEqual({ flags: 128, tag: 'iodef', value: 'mailto:sec@example.com' });
});
