/** Setup wizard (docs/16 C20, M-SETUP): steps and the rule that lets the user move past each one. */
export const SETUP_STEPS = ['welcome', 'requirements', 'database', 'instance', 'admin', 'server', 'review'] as const;
/** "Restaurar backup": the archive brings instance, admin and servers, so it replaces those steps. */
export const RESTORE_STEPS = ['welcome', 'requirements', 'database', 'restore'] as const;
export type SetupStep = (typeof SETUP_STEPS)[number] | (typeof RESTORE_STEPS)[number];

export const stepsFor = (mode: string): readonly SetupStep[] => (mode === 'restore' ? RESTORE_STEPS : SETUP_STEPS);

export interface SetupState {
    mode: string;
    blocked: boolean;
    /** Last "test connection" result; null = not tested. Installation runs on the running connection. */
    database: { ok: boolean; version_ok: boolean; current: boolean } | null;
    instance: { organization_name: string; public_url: string; timezone: string };
    admin: { name: string; email: string; password: string; password_confirmation: string; require_two_factor: boolean; two_factor_confirmed: boolean };
    minPasswordLength: number;
    /** `driver_tested`: last connection test of the external driver succeeded. */
    server: { kind: string; default_ttl: number | null; driver_tested: boolean };
    /** Archive chosen and the overwrite confirmed. */
    restore: { file: boolean; confirmed: boolean };
}

const isUrl = (value: string) => {
    try {
        return ['http:', 'https:'].includes(new URL(value).protocol);
    } catch {
        return false;
    }
};

/** True when the step's own data lets the user go on. */
export function stepReady(step: SetupStep, s: SetupState): boolean {
    switch (step) {
        case 'welcome':
            return s.mode !== '' && s.instance.timezone !== '';
        case 'requirements':
            return !s.blocked;
        case 'database':
            return !!s.database && s.database.ok && s.database.version_ok && s.database.current;
        case 'instance':
            return s.instance.organization_name.trim() !== '' && isUrl(s.instance.public_url);
        case 'admin':
            return (
                s.admin.name.trim() !== '' &&
                /^\S+@\S+\.\S+$/.test(s.admin.email) &&
                s.admin.password.length >= s.minPasswordLength &&
                s.admin.password === s.admin.password_confirmation &&
                (!s.admin.require_two_factor || s.admin.two_factor_confirmed)
            );
        case 'server':
            return (
                ['node', 'driver', 'later'].includes(s.server.kind) &&
                (s.server.kind !== 'driver' || s.server.driver_tested) &&
                s.server.default_ttl !== null &&
                s.server.default_ttl >= 0
            );
        case 'restore':
            return s.restore.file && s.restore.confirmed;
        case 'review':
            return true;
    }
}

/** Index of the furthest step the user may open: every step before it is ready. */
export function furthestReachable(s: SetupState): number {
    const steps = stepsFor(s.mode);
    const blocked = steps.findIndex((step) => !stepReady(step, s));
    return blocked === -1 ? steps.length - 1 : blocked;
}

/** Step that owns a validation error key of `POST /setup` (`admin.email` → admin). */
export function stepOfError(key: string): SetupStep {
    const root = key.split('.')[0];
    if (root === 'mode') return 'welcome';
    if (root === 'requirements') return 'requirements';
    if (root === 'file' || root === 'password' || root === 'confirm') return 'restore';
    if (root === 'instance' || root === 'mail') return key === 'instance.timezone' || key === 'instance.locale' ? 'welcome' : 'instance';
    if (root === 'admin') return 'admin';
    return 'server';
}
