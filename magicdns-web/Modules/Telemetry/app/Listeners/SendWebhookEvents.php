<?php

declare(strict_types=1);

namespace Modules\Telemetry\Listeners;

use Illuminate\Auth\Events\Lockout;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Events\Dispatcher;
use Modules\Telemetry\Support\Webhooks\Webhooks;
use Modules\Zones\Contracts\ZoneDeletion;
use Modules\Zones\Events\ZoneDeletedEvent;
use Modules\Zones\Events\ZoneUpdatedEvent;

/**
 * Webhook events that are not incidents (docs/16 C30): zone created/deleted, records published, login lockout.
 */
final class SendWebhookEvents
{
    public function __construct(private ZoneDeletion $zones) {}

    public function subscribe(Dispatcher $events): void
    {
        $events->listen(ZoneUpdatedEvent::class, function (ZoneUpdatedEvent $e): void {
            $zone = (string) $this->zones->name($e->zoneId);
            Webhooks::dispatch('record_changed', __('Zone :zone published (serial :serial)', ['zone' => $zone, 'serial' => (string) $e->serial]),
                ['zone_id' => $e->zoneId, 'zone' => $zone, 'serial' => $e->serial]);
        });
        $events->listen(ZoneDeletedEvent::class, fn (ZoneDeletedEvent $e) => Webhooks::dispatch('zone_changed', __('Zone :zone deleted', ['zone' => $e->name]),
            ['action' => 'deleted', 'zone_id' => $e->zoneId, 'zone' => $e->name]));
        // shortcut: Zones has no "zone created" domain event; listens to its model's Eloquent event by name.
        $events->listen('eloquent.created: Modules\Zones\Models\Zone', fn (Model $zone) => Webhooks::dispatch('zone_changed',
            __('Zone :zone created', ['zone' => (string) $zone->getAttribute('name')]), ['action' => 'created', 'zone_id' => $zone->getKey(), 'zone' => $zone->getAttribute('name')]));
        $events->listen(Lockout::class, fn (Lockout $e) => Webhooks::dispatch('suspicious_login', __('Sign-in locked after repeated failures'),
            ['email' => (string) $e->request->input('email'), 'ip' => $e->request->ip()]));
    }
}
