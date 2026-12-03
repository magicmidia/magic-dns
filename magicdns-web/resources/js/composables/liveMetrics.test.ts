// Runs with `npm test` (Vitest).
import { expect, test } from 'vitest';
import { createFrameThrottle, deltaTone, healthLevel } from './liveMetrics';

test('frame throttle renders at most once per second under 50 events/s', () => {
    let clock = 0;
    const timers: { at: number; cb: () => void }[] = [];
    const renders: { at: number; v: number }[] = [];
    const throttle = createFrameThrottle<number>((v) => renders.push({ at: clock, v }), {
        now: () => clock,
        frame: (cb) => cb(),
        delay: (cb, ms) => timers.push({ at: clock + ms, cb }),
    });
    for (let i = 0; i < 150; i++) {
        clock = i * 20; // 50 events per second for 3 s
        for (const t of timers.filter((t) => t.at <= clock)) {
            timers.splice(timers.indexOf(t), 1);
            t.cb();
        }
        throttle.push(i);
    }
    expect(renders.length).toBeLessThanOrEqual(4);
    for (let i = 1; i < renders.length; i++) expect(renders[i].at - renders[i - 1].at).toBeGreaterThanOrEqual(1000);
    // Intermediate events are dropped: each render shows the latest value at that moment.
    expect(renders.every((r) => r.v >= r.at / 20 - 1)).toBe(true);
});

test('delta tone follows the KPI semantics', () => {
    expect(deltaTone(12.34, 'up')).toEqual({ text: '▲ 12.3%', tone: 'good', direction: 'up' });
    expect(deltaTone(-3, 'up')).toEqual({ text: '▼ 3.0%', tone: 'bad', direction: 'down' });
    expect(deltaTone(8, 'down')).toEqual({ text: '▲ 8.0%', tone: 'bad', direction: 'up' });
    expect(deltaTone(null, 'up')).toEqual({ text: '—', tone: 'neutral', direction: null });
    expect(deltaTone(5, 'neutral').tone).toBe('neutral');
});

test('health level changes when a node goes down', () => {
    expect(healthLevel(3, 3)).toBe('ok');
    expect(healthLevel(2, 3)).toBe('degraded');
    expect(healthLevel(0, 3)).toBe('down');
    expect(healthLevel(0, 0)).toBe('unknown');
});
