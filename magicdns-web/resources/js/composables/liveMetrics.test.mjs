// Runs with `npm test` (node --test; Node strips the TypeScript types of the imported module).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createFrameThrottle, deltaTone, healthLevel } from './liveMetrics.ts';

test('frame throttle renders at most once per second under 50 events/s', () => {
    let clock = 0;
    const timers = [];
    const renders = [];
    const throttle = createFrameThrottle((v) => renders.push({ at: clock, v }), {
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
    assert.ok(renders.length <= 4, `rendered ${renders.length} times`);
    for (let i = 1; i < renders.length; i++) assert.ok(renders[i].at - renders[i - 1].at >= 1000);
    // Intermediate events are dropped: each render shows the latest value at that moment.
    assert.ok(renders.every((r) => r.v >= r.at / 20 - 1));
});

test('delta tone follows the KPI semantics', () => {
    assert.deepEqual(deltaTone(12.34, 'up'), { text: '▲ 12.3%', tone: 'good', direction: 'up' });
    assert.deepEqual(deltaTone(-3, 'up'), { text: '▼ 3.0%', tone: 'bad', direction: 'down' });
    assert.deepEqual(deltaTone(8, 'down'), { text: '▲ 8.0%', tone: 'bad', direction: 'up' });
    assert.deepEqual(deltaTone(null, 'up'), { text: '—', tone: 'neutral', direction: null });
    assert.equal(deltaTone(5, 'neutral').tone, 'neutral');
});

test('health level changes when a node goes down', () => {
    assert.equal(healthLevel(3, 3), 'ok');
    assert.equal(healthLevel(2, 3), 'degraded');
    assert.equal(healthLevel(0, 3), 'down');
    assert.equal(healthLevel(0, 0), 'unknown');
});
