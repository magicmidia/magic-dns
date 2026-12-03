import { describe, expect, it } from 'vitest';
import { hasRole, MONITORING_DEFAULTS, profileData, profilePayload } from './driverTypes';

describe('server profile (M-SRV)', () => {
    it('sends blanks as null and monitoring null when it is off', () => {
        const data = profileData({ label: ' NS5 ', ipv4: '' });
        expect(profilePayload(data)).toEqual({ label: 'NS5', location: null, environment: null, ipv4: null, ipv6: null, monitoring: null });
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
