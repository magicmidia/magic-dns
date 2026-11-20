<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * A published zone, built from the latest revision snapshot (the same JSON as gw_v1_zone_snapshot).
 * Names are absolute FQDNs (lowercase, trailing dot); MX priority travels apart from the content.
 */
class ZoneDTO extends Data
{
    /**
     * @param  array{primary_ns: string, admin_email: string, serial: int, refresh: int, retry: int, expire: int, minimum: int}  $soa
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null}>  $records
     * @param  list<string>  $forwarders  forward zones: forwarders; stub zones: masters (docs/09)
     */
    public function __construct(
        public string $name,
        public string $type,
        public int $serial,
        public array $soa,
        public array $records = [],
        public array $forwarders = [],
        public bool $dnssec = false,
    ) {}

    /**
     * @param  array<string, mixed>  $snapshot  zone_revisions.snapshot
     */
    public static function fromSnapshot(string $name, int $serial, array $snapshot): self
    {
        /** @var array<string, int|string|null> $soa */
        $soa = (array) ($snapshot['soa'] ?? []);

        return new self(
            name: $name,
            type: (string) ($snapshot['type'] ?? 'native'),
            serial: $serial,
            soa: [
                'primary_ns' => (string) ($soa['primary_ns'] ?? 'localhost.'),
                'admin_email' => (string) ($soa['admin_email'] ?? 'hostmaster@localhost'),
                'serial' => $serial,
                'refresh' => (int) ($soa['refresh'] ?? 3600),
                'retry' => (int) ($soa['retry'] ?? 600),
                'expire' => (int) ($soa['expire'] ?? 1209600),
                'minimum' => (int) ($soa['minimum'] ?? 300),
            ],
            records: array_values(array_map(fn (array $r): array => [
                'name' => (string) $r['name'],
                'type' => (string) $r['type'],
                'content' => (string) $r['content'],
                'ttl' => (int) $r['ttl'],
                'priority' => isset($r['priority']) ? (int) $r['priority'] : null,
            ], (array) ($snapshot['records'] ?? []))),
            forwarders: array_values(array_map('strval', (array) ($snapshot['forwarders'] ?? []))),
            dnssec: (bool) ($snapshot['dnssec']['enabled'] ?? false),
        );
    }

    /**
     * Forward/stub zones carry destinations instead of records.
     */
    public function isForwarding(): bool
    {
        return in_array($this->type, ['forward', 'stub'], true);
    }
}
