<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

/**
 * Read-only zone data for the public query APIs (docs/16 C30), owned by Zones. `$classes` lists the zone classes
 * the API may expose (`external` always; `internal` / `reverse` only with their switch): any other zone is treated
 * as missing, so its existence never leaks.
 */
interface PublicZoneDirectory
{
    /**
     * Zone named $fqdn (lowercase, trailing dot).
     *
     * @param  list<string>  $classes
     * @return array{name: string, serial: int, updated_at: string|null, dnssec: bool, ds: list<string>, nameservers: list<string>, contact: string, records: list<array{name: string, type: string, ttl: int, content: string}>}|null
     */
    public function find(string $fqdn, array $classes): ?array;

    /**
     * @param  list<string>  $classes
     * @return array{data: list<array{name: string, serial: int, updated_at: string|null, dnssec: bool}>, total: int}
     */
    public function list(array $classes, int $page, int $perPage): array;

    /**
     * Enabled records of $fqdn/$type in the closest enclosing zone; null when no zone encloses the name.
     *
     * @param  list<string>  $classes
     * @return array{zone: string, records: list<array{name: string, type: string, ttl: int, content: string}>}|null
     */
    public function lookup(string $fqdn, string $type, array $classes): ?array;
}
