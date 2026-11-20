<?php

declare(strict_types=1);

namespace Modules\Nodes\Listeners;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;

/**
 * magic-dns-gateway LISTENs on magicdns_zone_changed, builds the delta and publishes it to NATS (docs/07 §3).
 * Both events fire after commit, so the gateway never reads an uncommitted revision.
 */
final class NotifyGatewayOfZoneChange
{
    public function zoneUpdated(ZoneUpdatedEvent $event): void
    {
        $this->notify(['zone_id' => $event->zoneId, 'serial' => $event->serial]);
    }

    public function zoneDeleted(ZoneDeletedEvent $event): void
    {
        $this->notify(['zone_id' => $event->zoneId, 'deleted' => true]);
    }

    /**
     * @param  array<string, string|int|bool>  $payload
     */
    private function notify(array $payload): void
    {
        DB::select("SELECT pg_notify('magicdns_zone_changed', ?)", [json_encode($payload, JSON_THROW_ON_ERROR)]);
    }
}
