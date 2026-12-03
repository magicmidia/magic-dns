/**
 * Query API form (M-INTEG, docs/16 C30): the 3 steps, which fields each holds and the checks the backend repeats
 * (PublicApiController::validated), so "Next" stops on the step that is wrong before the round trip.
 */
export const API_STEPS = [
    { label: 'Endpoint', fields: ['name', 'method', 'path', 'source', 'format', 'description'] },
    { label: 'Exposed data', fields: ['fields', 'include_internal', 'include_reverse'] },
    { label: 'Access & limits', fields: ['auth', 'rpm', 'daily_quota', 'cache_ttl', 'cors', 'published', 'log_calls'] },
] as const;

export interface ApiFormData {
    name: string;
    path: string;
    source: string;
    rpm: number | string;
    daily_quota: number | string;
    cache_ttl: number | string;
    cors: string;
}

const PATH = /^\/public\/v1(\/([A-Za-z0-9._~-]+|\{[a-z_][a-z0-9_]*\}))+$/;
const CORS = /^(\*|https?:\/\/[A-Za-z0-9.-]+(:\d+)?(\s*,\s*https?:\/\/[A-Za-z0-9.-]+(:\d+)?)*)$/;

/** Same normalisation as the backend: one leading slash, no trailing one. */
export const normalizePath = (path: string): string => `/${path.trim().replace(/^[/\s]+|[/\s]+$/g, '')}`;

/** `{name}` placeholders of a path, in order. */
export const pathParams = (path: string): string[] => [...path.matchAll(/\{([a-z_][a-z0-9_]*)\}/gi)].map((m) => m[1]);

/** Path parameters each data source takes (availability: the name; records: zone + name; status: none). */
const paramsFit = (source: string, count: number): boolean =>
    source === 'availability' ? count === 1 : source === 'records' ? count === 2 : source === 'status' ? count === 0 : count <= 1;

const inRange = (value: number | string, min: number, max: number): boolean => {
    const n = Number(value);
    return value !== '' && Number.isInteger(n) && n >= min && n <= max;
};

/** First problem of a step as a translation key, or null when the step is valid. */
export const stepError = (step: number, data: ApiFormData): string | null => {
    if (step === 0) {
        if (!data.name.trim()) return 'Enter the API name.';
        const path = normalizePath(data.path);
        if (!PATH.test(path)) return 'The path must start with /public/v1/ and use {parameter} for values.';
        if (!paramsFit(data.source, pathParams(path).length)) return 'The path parameters do not fit this data source.';
    }
    if (step === 2) {
        if (!inRange(data.rpm, 1, 100000)) return 'Requests per minute: 1 to 100000.';
        if (!inRange(data.daily_quota, 0, 100000000)) return 'Daily quota: 0 to 100000000.';
        if (!inRange(data.cache_ttl, 0, 86400)) return 'Response cache: 0 to 86400 s.';
        if (!CORS.test(data.cors.trim())) return 'CORS origins: * or a comma-separated list of http(s) origins.';
    }
    return null;
};

/** Step holding the first field with a server error (422), or -1. */
export const stepOfErrors = (errors: Record<string, unknown>): number =>
    API_STEPS.findIndex((s) => Object.keys(errors).some((key) => (s.fields as readonly string[]).includes(key.split('.')[0])));
