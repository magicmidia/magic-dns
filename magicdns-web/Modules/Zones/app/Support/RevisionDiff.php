<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

/**
 * Diff of two revision snapshots (docs/14 §2): records grouped by name+type (a "changed" RRset keeps its name and
 * type with other content/TTL), SOA fields and the other settings apart. `from` is the base, `to` the target.
 *
 * @phpstan-type DiffLine array{content: string, ttl: int, priority: int|null}
 * @phpstan-type RrsetDiff array{name: string, type: string, status: 'added'|'removed'|'changed', removed: list<DiffLine>, added: list<DiffLine>}
 * @phpstan-type FieldDiff array{field: string, from: mixed, to: mixed}
 * @phpstan-type Diff array{records: list<RrsetDiff>, soa: list<FieldDiff>, settings: list<FieldDiff>, summary: array{added: int, removed: int, changed: int}}
 */
final class RevisionDiff
{
    /** Snapshot keys outside records/SOA that the diff reports (docs/09, docs/12). */
    private const SETTINGS = ['type', 'forwarders', 'dnssec', 'transfer', 'tsig_key'];

    /**
     * @param  array<string, mixed>  $from
     * @param  array<string, mixed>  $to
     * @return Diff
     */
    public static function compare(array $from, array $to): array
    {
        $before = self::rrsets($from['records'] ?? []);
        $after = self::rrsets($to['records'] ?? []);
        $records = [];
        $summary = ['added' => 0, 'removed' => 0, 'changed' => 0];

        $keys = array_unique([...array_keys($before), ...array_keys($after)]);
        sort($keys);
        foreach ($keys as $key) {
            $old = $before[$key] ?? [];
            $new = $after[$key] ?? [];
            $removed = array_values(array_diff_key($old, $new));
            $added = array_values(array_diff_key($new, $old));
            if ($removed === [] && $added === []) {
                continue;
            }
            $status = $old === [] ? 'added' : ($new === [] ? 'removed' : 'changed');
            $summary[$status]++;
            [$name, $type] = explode('|', $key, 2);
            $records[] = ['name' => $name, 'type' => $type, 'status' => $status, 'removed' => $removed, 'added' => $added];
        }

        return [
            'records' => $records,
            'soa' => self::fields((array) ($from['soa'] ?? []), (array) ($to['soa'] ?? []), ['serial']),
            'settings' => self::fields(
                array_intersect_key($from, array_flip(self::SETTINGS)),
                array_intersect_key($to, array_flip(self::SETTINGS)),
            ),
            'summary' => $summary,
        ];
    }

    /**
     * API shape (docs/08): flat `added`/`removed` records and `changed` = same name+type paired `{from, to}`.
     *
     * @param  Diff  $diff
     * @return array{added: list<array<string, mixed>>, removed: list<array<string, mixed>>, changed: list<array{name: string, type: string, from: DiffLine, to: DiffLine}>}
     */
    public static function flat(array $diff): array
    {
        $out = ['added' => [], 'removed' => [], 'changed' => []];
        foreach ($diff['records'] as $set) {
            $head = ['name' => $set['name'], 'type' => $set['type']];
            $pairs = min(count($set['removed']), count($set['added']));
            for ($i = 0; $i < $pairs; $i++) {
                $out['changed'][] = [...$head, 'from' => $set['removed'][$i], 'to' => $set['added'][$i]];
            }
            foreach (array_slice($set['added'], $pairs) as $line) {
                $out['added'][] = [...$head, ...$line];
            }
            foreach (array_slice($set['removed'], $pairs) as $line) {
                $out['removed'][] = [...$head, ...$line];
            }
        }

        return $out;
    }

    /**
     * "name|TYPE" → [canonical line key → line].
     *
     * @return array<string, array<string, DiffLine>>
     */
    private static function rrsets(mixed $records): array
    {
        $sets = [];
        foreach (is_array($records) ? $records : [] as $r) {
            $line = ['content' => (string) $r['content'], 'ttl' => (int) $r['ttl'], 'priority' => isset($r['priority']) ? (int) $r['priority'] : null];
            $sets[$r['name'].'|'.$r['type']][$line['priority'].' '.$line['ttl'].' '.$line['content']] = $line;
        }

        return $sets;
    }

    /**
     * @param  array<string, mixed>  $from
     * @param  array<string, mixed>  $to
     * @param  list<string>  $ignore
     * @return list<FieldDiff>
     */
    private static function fields(array $from, array $to, array $ignore = []): array
    {
        $out = [];
        $keys = array_diff(array_unique([...array_keys($from), ...array_keys($to)]), $ignore);
        sort($keys);
        foreach ($keys as $field) {
            // jsonb reorders object keys: compare canonically.
            if (self::canonical($from[$field] ?? null) !== self::canonical($to[$field] ?? null)) {
                $out[] = ['field' => (string) $field, 'from' => $from[$field] ?? null, 'to' => $to[$field] ?? null];
            }
        }

        return $out;
    }

    private static function canonical(mixed $value): string
    {
        if (is_array($value) && ! array_is_list($value)) {
            ksort($value);
        }

        return (string) json_encode($value);
    }
}
