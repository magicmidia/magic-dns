<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneDeletingEvent;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\ReversePtr;

final readonly class DeleteZoneAction
{
    public function __construct(private ReversePtr $reversePtr) {}

    /**
     * Deleting a zone deletes the PTRs its A/AAAA created elsewhere, like deleting each record would (docs/14 §3).
     *
     * @return list<string> warnings: PTRs kept (unlinked) in reverse zones the actor may not manage
     */
    public function handle(Zone $zone, ?string $actorId = null): array
    {
        // One transaction: after-commit work queued by ZoneDeletingEvent listeners runs once the zone is gone.
        $warnings = DB::transaction(function () use ($zone, $actorId): array {
            $warnings = $this->reversePtr->removeForZone($zone, $actorId);
            ZoneDeletingEvent::dispatch($zone->id, $zone->name, $zone->type->value);
            $zone->delete();

            return $warnings;
        });
        ZoneDeletedEvent::dispatch($zone->id, $zone->view_id, $zone->name);

        return $warnings;
    }
}
