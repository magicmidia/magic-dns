import { describe, expect, it } from 'vitest';
import { normalizePath, pathParams, stepError, stepOfErrors } from './publicApiForm';

const base = { name: 'Whois', path: '/public/v1/whois/{domain}', source: 'domains', rpm: 60, daily_quota: 10000, cache_ttl: 60, cors: '*' };

describe('query API form steps', () => {
    it('normalises the path and reads its parameters', () => {
        expect(normalizePath(' public/v1/records/{zone}/{name}/ ')).toBe('/public/v1/records/{zone}/{name}');
        expect(pathParams('/public/v1/records/{zone}/{name}')).toEqual(['zone', 'name']);
    });

    it('stops the endpoint step on a bad name, path or parameter count', () => {
        expect(stepError(0, base)).toBeNull();
        expect(stepError(0, { ...base, name: ' ' })).toBe('Enter the API name.');
        expect(stepError(0, { ...base, path: '/api/whois' })).toMatch(/must start with/);
        expect(stepError(0, { ...base, source: 'records' })).toBe('The path parameters do not fit this data source.');
        expect(stepError(0, { ...base, source: 'status', path: '/public/v1/status' })).toBeNull();
    });

    it('checks limits and CORS on the last step and maps server errors to steps', () => {
        expect(stepError(2, base)).toBeNull();
        expect(stepError(2, { ...base, rpm: 0 })).toMatch(/Requests per minute/);
        expect(stepError(2, { ...base, daily_quota: '' })).toMatch(/Daily quota/);
        expect(stepError(2, { ...base, cors: 'https://a.example, https://b.example:8443' })).toBeNull();
        expect(stepError(2, { ...base, cors: 'ftp://x' })).toMatch(/CORS/);
        expect(stepOfErrors({ 'fields.0': 'x' })).toBe(1);
        expect(stepOfErrors({ cors: 'x', path: 'y' })).toBe(0);
        expect(stepOfErrors({})).toBe(-1);
    });
});
