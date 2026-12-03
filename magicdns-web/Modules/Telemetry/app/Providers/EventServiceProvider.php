<?php

namespace Modules\Telemetry\Providers;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;
use Modules\Nodes\Events\NodeHeartbeatRecordedEvent;
use Modules\Nodes\Events\NodeIsolatedEvent;
use Modules\Telemetry\Actions\SyncNodeAlertsAction;
use Modules\Telemetry\Listeners\MaintainPartitionsAfterMigrate;
use Modules\Telemetry\Listeners\RecordAuthEvent;
use Modules\Telemetry\Listeners\RecordNodeIsolation;
use Modules\Telemetry\Listeners\SendWebhookEvents;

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
        // Source `auth` of the system logs (docs/16 C24).
        Login::class => [RecordAuthEvent::class],
        Logout::class => [RecordAuthEvent::class],
        Failed::class => [RecordAuthEvent::class],
        Lockout::class => [RecordAuthEvent::class],
    ];

    /**
     * Webhook events (docs/16 C30).
     *
     * @var array<int, class-string>
     */
    protected $subscribe = [SendWebhookEvents::class];

    /**
     * Configure the proper event listeners for email verification.
     */
    protected function configureEmailVerification(): void {}
}
