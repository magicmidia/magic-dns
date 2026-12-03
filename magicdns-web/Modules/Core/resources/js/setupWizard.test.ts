import { expect, test } from 'vitest';
import { furthestReachable, type SetupState, stepOfError, stepReady } from './setupWizard';

const ready = (): SetupState => ({
    mode: 'new',
    blocked: false,
    database: { ok: true, version_ok: true, current: true },
    instance: { organization_name: 'Org', public_url: 'https://dns.example.test', timezone: 'UTC' },
    admin: { name: 'Admin', email: 'admin@example.test', password: 'correct-horse-battery', password_confirmation: 'correct-horse-battery' },
    minPasswordLength: 12,
    server: { kind: 'later', default_ttl: 3600 },
});

test('a complete wizard reaches the review', () => {
    expect(furthestReachable(ready())).toBe(6);
});

test('failed requirements and an untested or foreign database stop the wizard', () => {
    expect(furthestReachable({ ...ready(), blocked: true })).toBe(1);
    expect(furthestReachable({ ...ready(), database: null })).toBe(2);
    expect(stepReady('database', { ...ready(), database: { ok: true, version_ok: false, current: true } })).toBe(false);
    expect(stepReady('database', { ...ready(), database: { ok: true, version_ok: true, current: false } })).toBe(false);
});

test('admin step follows the password policy and the confirmation', () => {
    const s = ready();
    expect(stepReady('admin', { ...s, admin: { ...s.admin, password: 'short', password_confirmation: 'short' } })).toBe(false);
    expect(stepReady('admin', { ...s, admin: { ...s.admin, password_confirmation: 'other-password-123' } })).toBe(false);
    expect(stepReady('instance', { ...s, instance: { ...s.instance, public_url: 'ftp://x' } })).toBe(false);
});

test('validation errors map back to their step', () => {
    expect(stepOfError('admin.email')).toBe('admin');
    expect(stepOfError('instance.timezone')).toBe('welcome');
    expect(stepOfError('mail.host')).toBe('instance');
    expect(stepOfError('dns.default_ttl')).toBe('server');
});
