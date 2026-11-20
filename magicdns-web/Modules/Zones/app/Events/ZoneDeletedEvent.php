<?php

declare(strict_types=1);

namespace Modules\Zones\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Raised after a zone is deleted, so sync can tell nodes to drop it (SYNC_ACTION_DELETE).
 */
final class ZoneDeletedEvent
{
    use Dispatchable;

    public function __construct(
        public readonly string $zoneId,
        public readonly string $viewId,
        public readonly string $name,
    ) {}
}
