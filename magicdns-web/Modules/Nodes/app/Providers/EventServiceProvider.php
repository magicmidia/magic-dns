<?php

namespace Modules\Nodes\Providers;

use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Nodes\Listeners\NotifyGatewayOfZoneChange;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;

class EventServiceProvider extends ServiceProvider
{
    /**
     * Nodes listens to Zones events, so Zones never depends on Nodes.
     *
     * @var array<string, array<int, string>>
     */
    protected $listen = [
        ZoneUpdatedEvent::class => [NotifyGatewayOfZoneChange::class.'@zoneUpdated'],
        ZoneDeletedEvent::class => [NotifyGatewayOfZoneChange::class.'@zoneDeleted'],
    ];

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
