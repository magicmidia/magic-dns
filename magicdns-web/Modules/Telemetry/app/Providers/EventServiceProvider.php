<?php

namespace Modules\Telemetry\Providers;

use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Nodes\Events\NodeHeartbeatRecordedEvent;
use Modules\Nodes\Events\NodeIsolatedEvent;
use Modules\Telemetry\Actions\SyncNodeAlertsAction;
use Modules\Telemetry\Listeners\MaintainPartitionsAfterMigrate;
use Modules\Telemetry\Listeners\RecordNodeIsolation;

class EventServiceProvider extends ServiceProvider
{
    /**
     * The event handler mappings for the application.
     *
     * @var array<string, array<int, string>>
     */
    protected $listen = [
        MigrationsEnded::class => [MaintainPartitionsAfterMigrate::class],
        NodeIsolatedEvent::class => [RecordNodeIsolation::class],
        NodeHeartbeatRecordedEvent::class => [SyncNodeAlertsAction::class],
    ];

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
