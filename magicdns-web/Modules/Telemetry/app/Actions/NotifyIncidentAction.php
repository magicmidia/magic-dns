<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Modules\Core\Enums\Permission;
use Modules\Core\Support\Notifier;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Jobs\SendIncidentNotificationJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\NotificationChannel;
use Modules\Telemetry\Support\Webhooks\Webhooks;

/**
 * Queues one delivery per enabled channel whose minimum severity the incident reaches (docs/11 §6), and the
 * webhooks of the incident's event when it opens (docs/16 C30).
 */
final class NotifyIncidentAction
{
    /**
     * @param  'opened'|'escalated'|'resolved'  $event
     */
    public function handle(Incident $incident, string $event): void
    {
        if ($event === 'opened') {
            Webhooks::incidentOpened($incident);
            self::notificationCenter($incident);
        }
        NotificationChannel::query()->where('enabled', true)->get()
            ->filter(fn (NotificationChannel $channel): bool => $incident->severity->atLeast($channel->min_severity) && self::wanted($channel, $incident, $event))
            ->each(fn (NotificationChannel $channel) => SendIncidentNotificationJob::dispatch($channel->id, $incident->id, $event));
    }

    /**
     * Bell / alert e-mail (docs/16 C39): a node that stopped answering is `node_down`, a zone that failed to reach a
     * node is `replication_failed` (also to the users who follow that zone as a favorite).
     */
    private static function notificationCenter(Incident $incident): void
    {
        $event = match ($incident->category) {
            IncidentCategory::HeartbeatLost => 'node_down',
            IncidentCategory::SyncFailed, IncidentCategory::DriverSync => 'replication_failed',
            default => null,
        };
        if ($event === null) {
            return;
        }

        Notifier::send($event, $incident->title, (string) $incident->details, url('/incidents?selected='.$incident->id),
            subject: $incident->fingerprint, audience: Permission::NodesManage,
            users: $event === 'replication_failed' && $incident->zone_id !== null ? Notifier::favoriteWatchers($incident->zone_id) : [],
            severity: $incident->severity->value);
    }

    /**
     * Channel options (docs/16 C29): no resolution message without auto_resolve, no escalation message when grouped
     * by incident, and only crit inside the quiet hours (a window may cross midnight).
     */
    private static function wanted(NotificationChannel $channel, Incident $incident, string $event): bool
    {
        $options = $channel->options ?? [];
        if (($event === 'resolved' && ! ($options['auto_resolve'] ?? true)) || ($event === 'escalated' && ($options['group_by_incident'] ?? false))) {
            return false;
        }
        $quiet = $options['quiet_hours'] ?? null;
        if ($quiet === null || $incident->severity === Severity::Crit) {
            return true;
        }
        $now = now()->format('H:i');
        $inside = $quiet['start'] <= $quiet['end'] ? $now >= $quiet['start'] && $now < $quiet['end'] : $now >= $quiet['start'] || $now < $quiet['end'];

        return ! $inside;
    }
}
