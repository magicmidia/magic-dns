<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\PowerDnsAuth;

use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Data\ZoneDTO;

/**
 * MagicDNS records ↔ PowerDNS RRsets (presentation format) and the RRset diff sent with PATCH.
 *
 * @phpstan-type Rrset array{name: string, type: string, ttl: int, records: list<string>}
 */
final class RrsetMapper
{
    /** Record types MagicDNS stores (RecordType); others are skipped on import with a warning. */
    private const array IMPORTED = ['A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT', 'SRV', 'CAA', 'PTR', 'NAPTR', 'DS', 'TLSA', 'SSHFP', 'SVCB', 'HTTPS', 'ALIAS'];

    /** TXT character-strings are at most 255 bytes (RFC 1035 §3.3.14). */
    private const int TXT_CHUNK = 255;

    /**
     * Desired RRsets of a zone, SOA included (serial from MagicDNS, TTL = minimum like the native nodes).
     *
     * @return array<string, Rrset> keyed by "name|TYPE"
     */
    public static function desired(ZoneDTO $zone): array
    {
        $sets = [self::key($zone->name, 'SOA') => [
            'name' => $zone->name, 'type' => 'SOA', 'ttl' => $zone->soa['minimum'], 'records' => [self::soaContent($zone->soa)],
        ]];

        foreach ($zone->records as $record) {
            $key = self::key($record['name'], $record['type']);
            $sets[$key] ??= ['name' => strtolower($record['name']), 'type' => $record['type'], 'ttl' => $record['ttl'], 'records' => []];
            $sets[$key]['records'][] = self::content($record['type'], $record['content'], $record['priority']);
        }

        return $sets;
    }

    /**
     * RRsets as returned by GET /zones/{id}. Disabled records keep a marker so a diff re-enables them.
     *
     * @param  list<array{name: string, type: string, ttl: int, records: list<array{content: string, disabled?: bool}>}>  $rrsets
     * @return array<string, Rrset>
     */
    public static function current(array $rrsets): array
    {
        $sets = [];
        foreach ($rrsets as $rrset) {
            $sets[self::key($rrset['name'], $rrset['type'])] = [
                'name' => strtolower($rrset['name']),
                'type' => $rrset['type'],
                'ttl' => (int) $rrset['ttl'],
                'records' => array_map(fn (array $r): string => ($r['disabled'] ?? false) ? '!disabled '.$r['content'] : $r['content'], $rrset['records']),
            ];
        }

        return $sets;
    }

    /**
     * PATCH body rrsets: REPLACE what differs or is missing, DELETE what MagicDNS does not have (managed mode:
     * MagicDNS is the source of truth). Unchanged RRsets are left alone.
     *
     * @param  array<string, Rrset>  $current
     * @param  array<string, Rrset>  $desired
     * @return list<array<string, mixed>>
     */
    public static function diff(array $current, array $desired): array
    {
        $changes = [];

        foreach ($desired as $key => $set) {
            $existing = $current[$key] ?? null;
            if ($existing !== null && $existing['ttl'] === $set['ttl'] && self::normalized($existing) === self::normalized($set)) {
                continue;
            }
            $changes[] = [
                'name' => $set['name'], 'type' => $set['type'], 'ttl' => $set['ttl'], 'changetype' => 'REPLACE',
                'records' => array_map(fn (string $c): array => ['content' => $c, 'disabled' => false], $set['records']),
            ];
        }

        foreach (array_diff_key($current, $desired) as $set) {
            $changes[] = ['name' => $set['name'], 'type' => $set['type'], 'changetype' => 'DELETE'];
        }

        return $changes;
    }

    /**
     * A PowerDNS zone (GET /zones/{id} with rrsets) as MagicDNS records; anything else becomes a warning.
     *
     * @param  array{name: string, kind?: string, serial?: int, rrsets?: list<array{name: string, type: string, ttl: int, records: list<array{content: string, disabled?: bool}>}>}  $zone
     */
    public static function toImported(array $zone): ImportedZoneDTO
    {
        $name = strtolower($zone['name']);
        $records = [];
        $warnings = [];
        $soa = [];

        if (($zone['kind'] ?? 'Native') === 'Slave') {
            $warnings[] = __('Secondary zone on the server: imported as a native zone with its current records.');
        }

        foreach ($zone['rrsets'] ?? [] as $rrset) {
            $type = strtoupper($rrset['type']);
            $owner = strtolower($rrset['name']);

            if ($type === 'SOA') {
                $soa = self::parseSoa($rrset['records'][0]['content'] ?? '');

                continue;
            }

            if (! in_array($type, self::IMPORTED, true)) {
                $warnings[] = __(':type records at :name were skipped (type not supported by MagicDNS).', ['type' => $type, 'name' => $owner]);

                continue;
            }

            foreach ($rrset['records'] as $record) {
                if ($record['disabled'] ?? false) {
                    $warnings[] = __('Disabled :type record at :name was skipped.', ['type' => $type, 'name' => $owner]);

                    continue;
                }

                $records[] = ['name' => $owner, 'type' => $type, ...self::fromContent($type, $record['content']), 'ttl' => (int) $rrset['ttl']];
            }
        }

        return new ImportedZoneDTO(name: $name, type: 'native', serial: (int) ($zone['serial'] ?? 0), soa: $soa, records: $records, warnings: $warnings);
    }

    /**
     * @param  array{primary_ns: string, admin_email: string, serial: int, refresh: int, retry: int, expire: int, minimum: int}  $soa
     */
    public static function soaContent(array $soa): string
    {
        return implode(' ', [
            strtolower($soa['primary_ns']), self::rname($soa['admin_email']), $soa['serial'], $soa['refresh'], $soa['retry'], $soa['expire'], $soa['minimum'],
        ]);
    }

    public static function content(string $type, string $content, ?int $priority): string
    {
        return match ($type) {
            // MX and SRV keep their priority in its own column in MagicDNS (docs/14 §3).
            'MX', 'SRV' => ($priority ?? 0).' '.strtolower($content),
            'PTR', 'ALIAS' => strtolower($content),
            'TXT' => self::quoteTxt($content),
            'CNAME', 'NS' => strtolower($content),
            default => $content,
        };
    }

    /**
     * TXT text → `"chunk" "chunk"` with `"` and `\` escaped.
     */
    public static function quoteTxt(string $text): string
    {
        $chunks = $text === '' ? [''] : str_split($text, self::TXT_CHUNK);

        return implode(' ', array_map(fn (string $c): string => '"'.addcslashes($c, '"\\').'"', $chunks));
    }

    /**
     * `"a" "b"` → `ab`, decoding `\"`, `\\` and `\DDD`. Unquoted content is returned as is.
     */
    public static function unquoteTxt(string $content): string
    {
        if (preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/s', $content, $matches) < 1) {
            return trim($content);
        }

        return implode('', array_map(fn (string $s): string => (string) preg_replace_callback(
            '/\\\\(\d{3}|.)/s',
            fn (array $m): string => strlen($m[1]) === 3 ? chr((int) $m[1]) : $m[1],
            $s,
        ), $matches[1]));
    }

    /**
     * `hostmaster@corp.test` → `hostmaster.corp.test.` (dots of the local part escaped, RFC 1035 §8).
     */
    public static function rname(string $email): string
    {
        [$local, $domain] = array_pad(explode('@', $email, 2), 2, 'localhost');

        return str_replace('.', '\\.', $local).'.'.rtrim(strtolower($domain), '.').'.';
    }

    public static function email(string $rname): string
    {
        $parts = preg_split('/(?<!\\\\)\./', rtrim($rname, '.'), 2) ?: [$rname];

        return str_replace('\\.', '.', $parts[0]).'@'.($parts[1] ?? 'localhost');
    }

    private static function key(string $name, string $type): string
    {
        return strtolower($name).'|'.strtoupper($type);
    }

    /**
     * @param  Rrset  $set
     * @return list<string>
     */
    private static function normalized(array $set): array
    {
        $records = array_map(fn (string $c): string => $set['type'] === 'TXT'
            ? self::quoteTxt(self::unquoteTxt($c))
            : strtolower((string) preg_replace('/\s+/', ' ', trim($c))), $set['records']);
        sort($records);

        return $records;
    }

    /**
     * @return array{content: string, priority: int|null}
     */
    private static function fromContent(string $type, string $content): array
    {
        return match ($type) {
            'MX', 'SRV' => (function () use ($content): array {
                [$priority, $host] = array_pad(preg_split('/\s+/', trim($content), 2) ?: [], 2, '');

                return ['content' => strtolower($host), 'priority' => (int) $priority];
            })(),
            'TXT' => ['content' => self::unquoteTxt($content), 'priority' => null],
            'CNAME', 'NS' => ['content' => strtolower($content), 'priority' => null],
            default => ['content' => $content, 'priority' => null],
        };
    }

    /**
     * @return array{primary_ns?: string, admin_email?: string, refresh?: int, retry?: int, expire?: int, minimum?: int}
     */
    private static function parseSoa(string $content): array
    {
        $f = preg_split('/\s+/', trim($content)) ?: [];
        if (count($f) < 7) {
            return [];
        }

        return [
            'primary_ns' => strtolower($f[0]), 'admin_email' => self::email($f[1]),
            'refresh' => (int) $f[3], 'retry' => (int) $f[4], 'expire' => (int) $f[5], 'minimum' => (int) $f[6],
        ];
    }
}
