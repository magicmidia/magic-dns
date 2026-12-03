<?php

namespace Modules\Zones\Providers;

use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Nodes\Events\NodeConfigSavedEvent;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;
use Modules\Zones\Listeners\RecompileCatalogZone;

class EventServiceProvider extends ServiceProvider
{
    /**
     * The event handler mappings for the application.
     *
     * @var array<string, array<int, string>>
     */
    protected $listen = [
        ZoneUpdatedEvent::class => [RecompileCatalogZone::class.'@zoneUpdated'],
        ZoneDeletedEvent::class => [RecompileCatalogZone::class.'@zoneDeleted'],
        NodeConfigSavedEvent::class => [RecompileCatalogZone::class.'@nodeConfigSaved'],
    ];

    /**
     * Indicates if events should be discovered.
     *
     * @var bool
     */
    protected static $shouldDiscoverEvents = true;

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
