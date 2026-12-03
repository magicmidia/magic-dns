import type { SharedProps } from '@/types';

/**
 * Display preferences (docs/16 C23 defaults, C28 per user): language, time zone, date format and density, applied to
 * the whole page on load and on every Inertia visit (app.ts).
 */
interface Display {
    locale: string;
    timeZone: string | undefined;
    dateFormat: string;
}

export const DEFAULT_DATE_FORMAT = 'dd/MM/yyyy HH:mm';
const current: Display = { locale: document.documentElement.lang || 'pt-BR', timeZone: undefined, dateFormat: DEFAULT_DATE_FORMAT };

export function applyPreferences(props: Pick<SharedProps, 'app' | 'auth'>): void {
    const prefs = props.auth.user?.preferences ?? {};
    const str = (value: unknown) => (typeof value === 'string' && value !== '' ? value : undefined);
    current.locale = (str(prefs.locale) ?? document.documentElement.lang ?? 'pt-BR').replace('_', '-');
    current.timeZone = str(prefs.timezone) ?? str(props.app.timezone);
    current.dateFormat = str(prefs.date_format) ?? DEFAULT_DATE_FORMAT;
    document.documentElement.dataset.density = str(prefs.density) ?? 'comfortable';
}

/**
 * Formats a date with the user's pattern (`dd`, `MM`, `yyyy`, `yy`, `HH`, `mm`, `ss`) in their time zone.
 */
export function formatDateTime(value: string | number | Date | null | undefined, display: Display = current): string {
    if (value === null || value === undefined || value === '') return '';
    const date = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    const parts = Object.fromEntries(
        new Intl.DateTimeFormat('en-GB', {
            timeZone: display.timeZone,
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hourCycle: 'h23',
        })
            .formatToParts(date)
            .map((p) => [p.type, p.value]),
    );
    const tokens: Record<string, string> = { yyyy: parts.year, yy: parts.year.slice(-2), MM: parts.month, dd: parts.day, HH: parts.hour, mm: parts.minute, ss: parts.second };
    return display.dateFormat.replace(/yyyy|yy|MM|dd|HH|mm|ss/g, (token) => tokens[token]);
}

/**
 * The pages format dates with `toLocale*String()`: without an explicit locale/time zone those now follow the
 * preferences instead of the browser's, and a bare `toLocaleString()` (date and time) uses the user's date format,
 * so every screen honours them without touching each one.
 */
export function localizeDates(): void {
    const proto = Date.prototype;
    for (const method of ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString'] as const) {
        const native = proto[method];
        proto[method] = function (this: Date, locales?: Intl.LocalesArgument, options?: Intl.DateTimeFormatOptions) {
            if (method === 'toLocaleString' && locales === undefined && options === undefined) return formatDateTime(this);
            return native.call(this, locales ?? current.locale, { timeZone: current.timeZone, ...options });
        };
    }
}
