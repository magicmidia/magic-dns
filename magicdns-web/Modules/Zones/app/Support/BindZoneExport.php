<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Modules\Zones\Contracts\ZoneExport;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Http\Controllers\ZoneHistoryController;
use Modules\Zones\Models\Zone;

final class BindZoneExport implements ZoneExport
{
    public function bindFiles(): iterable
    {
        $zones = Zone::query()->with('view:id,name')->whereIn('type', [ZoneType::Native, ZoneType::Master])->lazyById(100);
        foreach ($zones as $zone) {
            $view = preg_replace('/[^A-Za-z0-9._-]/', '_', (string) $zone->view?->name);

            yield $view.'/'.$zone->name.'zone' => ZoneHistoryController::exportText($zone, 'bind');
        }
    }
}
