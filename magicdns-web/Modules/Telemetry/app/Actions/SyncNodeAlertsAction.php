<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Modules\Nodes\Events\NodeHeartbeatRecordedEvent;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\AlertRule;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\States\Acknowledged;
use Modules\Telemetry\States\Open;

/**
 * Node alerts of a heartbeat → incidents (docs/16 C11). Fingerprint `kind:node:subject`: one incident per alert,
 * touched while reported; resolved once the alert is missing from two heartbeats in a row. Disabled rules are skipped.
 */
final readonly class SyncNodeAlertsAction
{
    public function __construct(private ResolveIncidentAction $resolve, private NotifyIncidentAction $notify) {}

    public function handle(NodeHeartbeatRecordedEvent $event): void
    {
        $rules = AlertRule::query()->where('enabled', true)->get()->keyBy(fn (AlertRule $rule): string => $rule->category->value);
        $active = Incident::query()->where('node_id', $event->nodeId)->whereState('status', [Open::class, Acknowledged::class])
            ->get()->filter(fn (Incident $i): bool => self::isNodeAlert($i->fingerprint))->keyBy('fingerprint');
        $now = now();

        foreach ($event->alerts as $alert) {
            $category = IncidentCategory::fromNodeAlert($alert['kind']);
            $rule = $category === null ? null : $rules->get($category->value);
            if ($rule === null) {
                continue;
            }

            $fingerprint = self::fingerprint($alert, $event->nodeId);
            $incident = $active->get($fingerprint);
            if ($incident !== null) {
                $incident->forceFill(['last_seen_at' => $now, 'occurrences' => $incident->occurrences + 1, 'details' => $alert['message']])->save();

                continue;
            }

            $incident = Incident::query()->create([
                'node_id' => $event->nodeId,
                'severity' => Severity::tryFrom($alert['severity']) ?? $rule->severity,
                'category' => $rule->category,
                'title' => $alert['subject'] === ''
                    ? __(':kind on :node', ['kind' => $alert['kind'], 'node' => $event->nodeName])
                    : __(':kind on :node: :subject', ['kind' => $alert['kind'], 'node' => $event->nodeName, 'subject' => $alert['subject']]),
                'details' => $alert['message'],
                'fingerprint' => $fingerprint,
                'last_seen_at' => $now,
            ]);
            $incident->record(IncidentEventType::Opened, $alert['message']);
            $this->notify->handle($incident, 'opened');
            $active->put($fingerprint, $incident);
        }

        $reported = array_map(fn (array $a): string => self::fingerprint($a, $event->nodeId), [...$event->alerts, ...$event->previousAlerts]);
        foreach ($active->reject(fn (Incident $i): bool => in_array($i->fingerprint, $reported, true)) as $incident) {
            $this->resolve->handle($incident, null, null, auto: true);
        }
    }

    /**
     * @param  array{kind: string, subject: string}  $alert
     */
    private static function fingerprint(array $alert, string $nodeId): string
    {
        return $alert['kind'].':'.$nodeId.':'.$alert['subject'];
    }

    /**
     * Incident opened from a node alert (`<alert kind>:<node ULID>:<subject>`), as opposed to a detector's: detectors
     * leave these alone and vice versa.
     */
    public static function isNodeAlert(string $fingerprint): bool
    {
        $parts = explode(':', $fingerprint, 3);

        return count($parts) === 3 && IncidentCategory::fromNodeAlert($parts[0]) !== null && preg_match('/^[0-9a-z]{26}$/', $parts[1]) === 1;
    }
}
