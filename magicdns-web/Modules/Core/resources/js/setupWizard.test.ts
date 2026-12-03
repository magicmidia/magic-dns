import { expect, test } from 'vitest';
import { furthestReachable, type SetupState, stepOfError, stepReady } from './setupWizard';

const ready = (): SetupState => ({
    mode: 'new',
    blocked: false,
    database: { ok: true, version_ok: true, current: true },
    instance: { organization_name: 'Org', public_url: 'https://dns.example.test', timezone: 'UTC' },
    admin: { name: 'Admin', email: 'admin@example.test', password: 'correct-horse-battery', password_confirmation: 'correct-horse-battery', require_two_factor: true, two_factor_confirmed: true },
    minPasswordLength: 12,
    server: { kind: 'later', default_ttl: 3600, driver_tested: false },
    restore: { file: false, confirmed: false },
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
    expect(stepReady('admin', { ...s, admin: { ...s.admin, two_factor_confirmed: false } })).toBe(false);
    expect(stepReady('admin', { ...s, admin: { ...s.admin, require_two_factor: false, two_factor_confirmed: false } })).toBe(true);
    expect(stepReady('instance', { ...s, instance: { ...s.instance, public_url: 'ftp://x' } })).toBe(false);
});

test('an external driver needs a successful connection test', () => {
    const s = ready();
    expect(stepReady('server', { ...s, server: { ...s.server, kind: 'driver' } })).toBe(false);
    expect(stepReady('server', { ...s, server: { ...s.server, kind: 'driver', driver_tested: true } })).toBe(true);
});

test('restore mode skips instance, admin and server and needs the archive and the confirmation', () => {
    const s = { ...ready(), mode: 'restore', instance: { organization_name: '', public_url: '', timezone: 'UTC' } };
    expect(furthestReachable(s)).toBe(3);
    expect(stepReady('restore', { ...s, restore: { file: true, confirmed: false } })).toBe(false);
    expect(stepReady('restore', { ...s, restore: { file: true, confirmed: true } })).toBe(true);
    expect(stepOfError('file')).toBe('restore');
});

test('validation errors map back to their step', () => {
    expect(stepOfError('admin.email')).toBe('admin');
    expect(stepOfError('instance.timezone')).toBe('welcome');
    expect(stepOfError('mail.host')).toBe('instance');
    expect(stepOfError('dns.default_ttl')).toBe('server');
});
