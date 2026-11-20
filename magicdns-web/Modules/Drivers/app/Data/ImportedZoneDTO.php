<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * A zone read from an external server (pullZones). Records use the MagicDNS shape; whatever could not be mapped
 * (unsupported types, disabled records) is a warning, never an error.
 */
class ImportedZoneDTO extends Data
{
    /**
     * @param  array{primary_ns?: string, admin_email?: string, refresh?: int, retry?: int, expire?: int, minimum?: int}  $soa
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null}>  $records
     * @param  list<string>  $warnings
     */
    public function __construct(
        public string $name,
        public string $type,
        public int $serial,
        public array $soa = [],
        public array $records = [],
        public array $warnings = [],
    ) {}
}
