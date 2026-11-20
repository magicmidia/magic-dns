<?php

declare(strict_types=1);

namespace Modules\Zones\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Raised after a zone revision is published (docs/02 §3.2, step 3).
 */
final class ZoneUpdatedEvent
{
    use Dispatchable;

    public function __construct(
        public readonly string $zoneId,
        public readonly string $revisionId,
        public readonly int $serial,
    ) {}
}
