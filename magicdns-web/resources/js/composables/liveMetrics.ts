// Pure helpers of the live widgets (no Vue/i18n imports: `npm test` runs them under plain Node).

export interface FrameThrottleOptions {
    intervalMs?: number;
    now?: () => number;
    frame?: (callback: () => void) => void;
    delay?: (callback: () => void, ms: number) => void;
}

/**
 * Coalesces a burst of updates into at most one `apply` per interval, on an animation frame: intermediate values are
 * dropped (only the latest wins). Animation frames do not run in hidden tabs, so updates pause there by themselves.
 */
export function createFrameThrottle<T>(apply: (value: T) => void, options: FrameThrottleOptions = {}) {
    const interval = options.intervalMs ?? 1000;
    const now = options.now ?? (() => performance.now());
    const frame = options.frame ?? ((callback) => void requestAnimationFrame(() => callback()));
    const delay = options.delay ?? ((callback, ms) => void setTimeout(callback, ms));
    let last = -Infinity;
    let pending = false;
    let latest: T;
    let stopped = false;

    const flush = () =>
        frame(() => {
            pending = false;
            if (stopped) return;
            last = now();
            apply(latest);
        });

    return {
        push(value: T) {
            latest = value;
            if (pending || stopped) return;
            pending = true;
            const wait = Math.max(0, last + interval - now());
            if (wait > 0) delay(flush, wait);
            else flush();
        },
        stop() {
            stopped = true;
        },
    };
}

export type DeltaSense = 'up' | 'down' | 'neutral';

/** "▲ 12.5%" / "▼ 3.0%" / "—", with the tone the KPI's semantics give it (more errors = bad). */
export function deltaTone(value: number | null | undefined, better: DeltaSense): { text: string; tone: 'good' | 'bad' | 'neutral'; direction: 'up' | 'down' | 'flat' | null } {
    if (value === null || value === undefined || !Number.isFinite(value)) return { text: '—', tone: 'neutral', direction: null };
    const rounded = Math.abs(value) < 0.05 ? 0 : value;
    const direction = rounded > 0 ? 'up' : rounded < 0 ? 'down' : 'flat';
    const arrow = direction === 'up' ? '▲' : direction === 'down' ? '▼' : '';
    const tone = direction === 'flat' || better === 'neutral' ? 'neutral' : direction === better ? 'good' : 'bad';
    return { text: `${arrow}${arrow ? ' ' : ''}${Math.abs(rounded).toFixed(1)}%`, tone, direction };
}

export type HealthLevel = 'ok' | 'degraded' | 'down' | 'unknown';

/** Cluster health dot: all online = ok, none online = down, anything in between = degraded. */
export function healthLevel(online: number, total: number): HealthLevel {
    if (total <= 0) return 'unknown';
    if (online >= total) return 'ok';
    return online <= 0 ? 'down' : 'degraded';
}
