<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Modules\Telemetry\Jobs\SendIncidentNotificationJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\NotificationChannel;

/**
 * Queues one delivery per enabled channel whose minimum severity the incident reaches (docs/11 §6).
 */
final class NotifyIncidentAction
{
    /**
     * @param  'opened'|'escalated'|'resolved'  $event
     */
    public function handle(Incident $incident, string $event): void
    {
        NotificationChannel::query()->where('enabled', true)->get()
            ->filter(fn (NotificationChannel $channel): bool => $incident->severity->atLeast($channel->min_severity))
            ->each(fn (NotificationChannel $channel) => SendIncidentNotificationJob::dispatch($channel->id, $incident->id, $event));
    }
}
