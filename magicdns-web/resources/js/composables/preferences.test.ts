import { expect, test } from 'vitest';
import { formatDateTime } from './preferences';

test('formats with the user pattern in the user time zone', () => {
    const when = '2026-12-03T14:05:09Z';
    expect(formatDateTime(when, { locale: 'pt-BR', timeZone: 'America/Sao_Paulo', dateFormat: 'dd/MM/yyyy HH:mm' })).toBe('03/12/2026 11:05');
    expect(formatDateTime(when, { locale: 'en', timeZone: 'UTC', dateFormat: 'yyyy-MM-dd HH:mm:ss' })).toBe('2026-12-03 14:05:09');
    expect(formatDateTime(null)).toBe('');
    expect(formatDateTime('not a date')).toBe('');
});
