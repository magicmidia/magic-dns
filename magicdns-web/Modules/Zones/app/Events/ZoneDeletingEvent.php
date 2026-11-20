<?php

declare(strict_types=1);

namespace Modules\Zones\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Raised right before a zone is deleted, while rows that reference it (node_zone_sync links of external nodes) still
 * exist; ZoneDeletedEvent follows once it is gone.
 */
final class ZoneDeletingEvent
{
    use Dispatchable;

    public function __construct(
        public readonly string $zoneId,
        public readonly string $name,
        public readonly string $type,
    ) {}
}
