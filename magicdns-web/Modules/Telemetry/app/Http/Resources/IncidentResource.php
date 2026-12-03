<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Telemetry\Actions\SyncNodeAlertsAction;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\IncidentEvent;

/**
 * Incident (API v1 and Incident Center). Events and trace only when the `events` relation is loaded (detail).
 *
 * @mixin Incident
 */
final class IncidentResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'severity' => $this->severity->value,
            'category' => $this->category->value,
            'title' => $this->title,
            'subject' => $this->subject(),
            'details' => $this->details,
            'status' => $this->status->getValue(),
            'node' => $this->node_id === null ? null : ['id' => $this->node_id, 'name' => $this->getAttribute('node_name')],
            'zone' => $this->zone_id === null ? null : ['id' => $this->zone_id, 'name' => $this->getAttribute('zone_name')],
            'occurrences' => $this->occurrences,
            'created_at' => $this->created_at->toIso8601ZuluString(),
            'last_seen_at' => $this->last_seen_at->toIso8601ZuluString(),
            'ack_by' => $this->ack_by,
            'ack_at' => $this->ack_at?->toIso8601ZuluString(),
            'resolved_at' => $this->resolved_at?->toIso8601ZuluString(),
            'trace_logs' => $this->when($this->relationLoaded('events'), fn () => $this->trace_logs),
            'events' => $this->when($this->relationLoaded('events'), fn () => $this->events->map(fn (IncidentEvent $e): array => [
                'id' => $e->id,
                'type' => $e->type->value,
                'message' => $e->message,
                'user' => $e->getAttribute('user_name'),
                'created_at' => $e->created_at->toIso8601ZuluString(),
            ])->values()),
        ];
    }

    /**
     * What the incident is about: the node alert's subject (upstream, certificate, key…), the client of an anomaly,
     * else the zone or the node. Null when only the title names it (blocklist, TSIG key).
     */
    private function subject(): ?string
    {
        $parts = explode(':', $this->fingerprint, 3);
        if (SyncNodeAlertsAction::isNodeAlert($this->fingerprint) && ($parts[2] ?? '') !== '') {
            return $parts[2];
        }
        if (str_starts_with($this->category->value, 'anomaly_') && isset($parts[1])) {
            return substr($this->fingerprint, strlen($parts[0]) + 1);
        }

        $name = $this->getAttribute('zone_name') ?? $this->getAttribute('node_name');

        return is_string($name) ? $name : null;
    }
}
