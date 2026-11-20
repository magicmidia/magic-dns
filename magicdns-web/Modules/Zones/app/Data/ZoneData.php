<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Modules\Zones\Enums\ZoneType;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * SOA inputs are required for native zones only; forward uses `forwarders`, stub uses `masters` (docs/09).
 * Format checks live in CreateZoneAction / DestinationValidator.
 */
class ZoneData extends Data
{
    /**
     * @param  array<int, mixed>|null  $forwarders
     * @param  array<int, mixed>|null  $masters
     */
    public function __construct(
        #[Max(253)]
        public string $name,
        #[Max(253)]
        public ?string $soa_primary_ns = null,
        #[Max(255)]
        public ?string $soa_admin_email = null,
        public ZoneType $type = ZoneType::Native,
        public ?array $forwarders = null,
        public ?array $masters = null,
    ) {}
}
