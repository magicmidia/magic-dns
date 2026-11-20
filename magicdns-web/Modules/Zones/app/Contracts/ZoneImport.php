<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

use Illuminate\Validation\ValidationException;

/**
 * Native zones created from records read elsewhere (driver import, docs/13 §2) for other modules.
 */
interface ZoneImport
{
    /**
     * Whether the default view already has a zone with this name.
     */
    public function exists(string $name): bool;

    /**
     * Creates the native zone with these records and publishes it. Records the RFC validator refuses (or of types
     * MagicDNS does not store) become warnings and are skipped; they never abort the zone.
     *
     * @param  array{primary_ns?: string, admin_email?: string, refresh?: int, retry?: int, expire?: int, minimum?: int}  $soa
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null}>  $records
     * @return array{zone_id: string, serial: int, imported: int, warnings: list<string>}
     *
     * @throws ValidationException invalid or already existing zone name
     */
    public function importNative(string $name, array $soa, array $records, ?string $actorId = null): array;
}
