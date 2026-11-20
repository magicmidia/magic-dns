<?php

namespace Modules\Nodes\Providers;

use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Filtering\Events\FilterBundlePublishedEvent;
use Modules\Nodes\Listeners\NotifyGatewayOfZoneChange;
use Modules\Nodes\Listeners\SyncExternalNodes;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneDeletingEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;

class EventServiceProvider extends ServiceProvider
{
    /**
     * Nodes listens to Zones events, so Zones never depends on Nodes.
     *
     * @var array<string, array<int, string>>
     */
    protected $listen = [
        ZoneUpdatedEvent::class => [NotifyGatewayOfZoneChange::class.'@zoneUpdated', SyncExternalNodes::class.'@zoneUpdated'],
        ZoneDeletingEvent::class => [SyncExternalNodes::class.'@zoneDeleting'],
        ZoneDeletedEvent::class => [NotifyGatewayOfZoneChange::class.'@zoneDeleted'],
        FilterBundlePublishedEvent::class => [SyncExternalNodes::class.'@filterBundlePublished'],
    ];

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
