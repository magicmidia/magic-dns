<?php

declare(strict_types=1);

namespace Modules\Core\Listeners;

use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\Notifier;
use Modules\Zones\Events\ZoneUpdatedEvent;

/**
 * `zone_changed` notification (docs/16 C39, off by default) for the holders of zones.manage.
 */
final class NotifyZoneChanged
{
    public function handle(ZoneUpdatedEvent $event): void
    {
        // shortcut: reads Zones' zone name directly (no Zones read contract for a single column).
        $name = (string) DB::table('zones')->where('id', $event->zoneId)->value('name');

        Notifier::send('zone_changed', __('Zone :zone published', ['zone' => $name]),
            __('Serial :serial is now being distributed.', ['serial' => (string) $event->serial]),
            url('/zones/'.$event->zoneId), subject: $event->zoneId, audience: Permission::ZonesManage);
    }
}
