<?php

declare(strict_types=1);

namespace Modules\Nodes\Listeners;

use Modules\Core\Support\Dialect;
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
        // docs/16 §2.7: clusters that lost the zone get ZoneDelta{deleted} on their subjects.
        $this->notify(['zone_id' => $event->zoneId, 'serial' => $event->serial]
            + ($event->removedClusters === [] ? [] : ['removed_clusters' => $event->removedClusters]));
    }

    public function zoneDeleted(ZoneDeletedEvent $event): void
    {
        $this->notify(['zone_id' => $event->zoneId, 'deleted' => true]);
    }

    /**
     * @param  array<string, string|int|bool|list<string>>  $payload
     */
    private function notify(array $payload): void
    {
        Dialect::notify('magicdns_zone_changed', $payload);
    }
}
