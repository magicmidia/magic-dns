<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneDeletingEvent;
use Modules\Zones\Models\Zone;

final class DeleteZoneAction
{
    public function handle(Zone $zone): void
    {
        ZoneDeletingEvent::dispatch($zone->id, $zone->name, $zone->type->value);
        $zone->delete();
        ZoneDeletedEvent::dispatch($zone->id, $zone->view_id, $zone->name);
    }
}
