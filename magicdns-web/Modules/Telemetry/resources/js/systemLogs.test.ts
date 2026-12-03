import { describe, expect, it } from 'vitest';
import { appendRows, formatLine, toQuery, type SystemLogRow } from './systemLogs';

const row = (second: number, message = 'm'): SystemLogRow => ({
    logged_at: `2026-12-02T10:00:${String(second).padStart(2, '0')}.000000Z`,
    source: 'node',
    node_id: 'n1',
    node: 'ns1',
    level: 'INFO',
    target: 'sync',
    message,
    fields: null,
});

describe('system logs live buffer', () => {
    it('drops rows already shown and keeps the newest `size`', () => {
        const buffer = [row(1), row(2)];
        const next = appendRows(buffer, [row(2), row(3), row(4)], 3);
        expect(next.map((r) => r.logged_at.slice(17, 19))).toEqual(['02', '03', '04']);
        expect(appendRows(next, [row(4)], 3)).toBe(next);
    });

    it('formats a line like the export and builds array queries', () => {
        expect(formatLine({ ...row(5, 'a\nb'), fields: { k: 'v' } })).toBe('2026-12-02T10:00:05.000000Z INFO   [node/ns1] sync: a\\nb {"k":"v"}');
        expect(toQuery({ sources: ['app', 'node:x'], levels: [], q: '', regex: true }, { since: 't' })).toBe('sources%5B%5D=app&sources%5B%5D=node%3Ax&regex=1&since=t');
    });
});
