import { describe, expect, it } from 'vitest';
import { configFromService, hasRole, MONITORING_DEFAULTS, profileData, profilePayload, SERVICE_DEFAULTS, serviceData, type NodeSections } from './driverTypes';

describe('server profile (M-SRV)', () => {
    it('sends blanks as null and monitoring null when it is off', () => {
        const data = profileData({ label: ' NS5 ', ipv4: '' });
        expect(profilePayload(data)).toEqual({ label: 'NS5', location: null, environment: null, ipv4: null, ipv6: null, server_roles: null, service: SERVICE_DEFAULTS, monitoring: null });
    });

    it('keeps the monitoring settings when it is on', () => {
        const data = profileData({}, { ...MONITORING_DEFAULTS, test_query: '  example.com. ', withdraw_ns: true });
        expect(profilePayload(data).monitoring).toEqual({ ...MONITORING_DEFAULTS, test_query: 'example.com.', withdraw_ns: true });
    });

    it('derives roles from capabilities', () => {
        expect(hasRole({ zones: true }, 'authoritative')).toBe(true);
        expect(hasRole({ forward_zones: true }, 'authoritative')).toBe(false);
        expect(hasRole({ filtering_rules: true }, 'filter')).toBe(true);
    });
});

describe('configFromService', () => {
    const sections: NodeSections = {
        transfer: null,
        recursion: { upstreams: [{ target: 'tls://1.1.1.1', spki_pin: 'pin' }], allow: ['10.0.0.0/8'] },
        listen: { dot: [], doh: [], doq: [], xot: false },
    };

    it('sends nothing when the form did not change an applied field', () => {
        const initial = serviceData({ transfer: { tsig_key: 'k.' } } as never, sections);
        const edited = serviceData({ transfer: { tsig_key: 'other.' } } as never, sections);
        expect(configFromService(edited, initial, sections)).toEqual({});
    });

    it('sends only the changed sections, whole, keeping upstream pins', () => {
        const initial = serviceData(null, sections);
        const edited = serviceData(null, sections);
        edited.resolution.upstreams = ['tls://1.1.1.1', 'quic://9.9.9.9'];
        edited.transfer.xot = true;

        const out = configFromService(edited, initial, sections);
        expect(Object.keys(out).sort()).toEqual(['listen', 'recursion']);
        expect(out.recursion.upstreams).toEqual([{ target: 'tls://1.1.1.1', spki_pin: 'pin' }, { target: 'quic://9.9.9.9', spki_pin: '' }]);
        expect(out.recursion.cache_entries).toBe(200000);
        expect(out.listen).toMatchObject({ xot: true, doh_path: '/dns-query' });
    });

    it('keeps a named ACL reference of the stored section through an edit', () => {
        const stored: NodeSections = { ...sections, recursion: { ...sections.recursion, allow: ['acl:office'] } };
        const initial = serviceData(null, stored);
        const edited = serviceData(null, stored);
        edited.resolution.qname_minimization = false;
        expect(configFromService(edited, initial, stored).recursion.allow).toEqual(['acl:office']);
    });
});
