<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use Modules\Drivers\Data\ZoneDTO;

/**
 * A/AAAA/CNAME of a linked zone as local entries of filtering resolvers (AdGuard rewrites, Pi-hole local DNS),
 * docs/13 §6. Ownership is by name: an entry inside the zone belongs to MagicDNS, except at or below a delegation
 * (an NS that is not at the apex), which belongs to the child zone.
 */
final readonly class LocalRecords
{
    /**
     * @param  list<array{name: string, type: string, content: string, ttl: int}>  $entries  lowercase, no trailing dot
     * @param  list<string>  $cuts  delegated names below the apex
     * @param  list<string>  $warnings
     */
    private function __construct(public string $apex, public array $entries = [], public array $cuts = [], public array $warnings = []) {}

    public static function fromZone(ZoneDTO $zone, string $engine, bool $wildcards): self
    {
        $apex = self::name($zone->name);
        $cuts = [];
        foreach ($zone->records as $record) {
            if ($record['type'] === 'NS' && self::name($record['name']) !== $apex) {
                $cuts[] = self::name($record['name']);
            }
        }
        $owner = new self($apex, cuts: array_values(array_unique($cuts)));

        $entries = [];
        $ignored = [];
        foreach ($zone->records as $record) {
            $name = self::name($record['name']);
            if (! $owner->owns($name) || in_array($record['type'], ['SOA', 'NS'], true)) {
                continue; // delegated, or zone plumbing
            }

            $wildcard = str_starts_with($name, '*.');
            if (! in_array($record['type'], ['A', 'AAAA', 'CNAME'], true) || ($wildcard && ! $wildcards)) {
                $label = $wildcard && ! $wildcards ? '*.'.$record['type'] : $record['type'];
                $ignored[$label] = ($ignored[$label] ?? 0) + 1;

                continue;
            }

            $content = $record['type'] === 'CNAME' ? self::name($record['content']) : strtolower($record['content']);
            $entries[$name.' '.$record['type'].' '.$content] = ['name' => $name, 'type' => $record['type'], 'content' => $content, 'ttl' => $record['ttl']];
        }

        $warnings = [];
        if ($ignored !== []) {
            ksort($ignored);
            $warnings[] = __('Records not supported by :engine were skipped: :list.', [
                'engine' => $engine,
                'list' => implode(', ', array_map(fn (string $type, int $n): string => "{$type} ×{$n}", array_keys($ignored), $ignored)),
            ]);
        }

        return new self($apex, array_values($entries), $owner->cuts, $warnings);
    }

    /**
     * Owner of a zone being deleted: every entry inside it (delegations are unknown without the zone).
     */
    public static function owner(string $zoneName): self
    {
        return new self(self::name($zoneName));
    }

    public function owns(string $name): bool
    {
        $name = self::name($name);
        if (! self::within($name, $this->apex)) {
            return false;
        }

        foreach ($this->cuts as $cut) {
            if (self::within($name, $cut)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Lowercase name without the trailing dot.
     */
    public static function name(string $name): string
    {
        return strtolower(rtrim(trim($name), '.'));
    }

    private static function within(string $name, string $apex): bool
    {
        return $name === $apex || str_ends_with($name, '.'.$apex);
    }
}
