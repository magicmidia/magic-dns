<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;

/**
 * Node shape of the public API v1 (docs/08). `zones` only when zoneSyncs was loaded with the zone join (NodeController::show).
 *
 * @mixin Node
 */
final class NodeResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'status' => $this->status->getValue(),
            'cluster' => $this->cluster ? ['id' => $this->cluster->id, 'name' => $this->cluster->name] : null,
            // docs/16 C32: identification and monitoring.
            'label' => $this->label,
            'location' => $this->location,
            'environment' => $this->environment,
            'ipv4' => $this->resource->getAttribute('ipv4'),
            'ipv6' => $this->resource->getAttribute('ipv6'),
            'monitoring' => $this->monitoring === null ? null : [...MonitorNodesJob::defaults(), ...$this->monitoring],
            'monitoring_state' => [
                'failures' => (int) ($this->monitoring_state['failures'] ?? 0),
                'checked_at' => $this->monitoring_state['checked_at'] ?? null,
                'last_error' => $this->monitoring_state['last_error'] ?? null,
                'ns_withdrawn_at' => $this->monitoring_state['withdrawn_at'] ?? null,
            ],
            'driver' => $this->driver_type,
            // docs/13 §2: managed | import_only | monitor_only (always managed for magic-dns); endpoint null for magic-dns.
            'sync_mode' => $this->sync_mode,
            'endpoint' => $this->endpoint,
            'version' => $this->version,
            'last_heartbeat_at' => $this->last_heartbeat_at?->toIso8601ZuluString(),
            'zones_synced' => (int) $this->resource->getAttribute('zones_synced'),
            'zones_total' => (int) $this->resource->getAttribute('zones_total'),
            'cache' => $this->cacheSummary(),
            // docs/16 C5/C6/C11/C13: isolation reason, last heartbeat metrics/alerts, config and filter sync state.
            'isolation' => $this->isolated_at === null ? null : [
                'reason' => $this->isolation_reason,
                'isolated_at' => $this->isolated_at->toIso8601ZuluString(),
                'isolated_by' => $this->isolated_by,
            ],
            'metrics' => $this->metrics,
            'alerts' => $this->alerts ?? [],
            'config' => $this->resource->configSummary(),
            'filter' => [
                'revision' => $this->filter_revision,
                'warnings' => $this->filter_warnings ?? [],
                'sync' => $this->filter_sync,
            ],
            'zones' => $this->whenLoaded('zoneSyncs', fn () => $this->zoneSyncs->map(fn (NodeZoneSync $sync): array => [
                'zone_id' => $sync->zone_id,
                'zone' => $sync->getAttribute('zone_name'),
                'synced_serial' => $sync->synced_serial,
                'zone_serial' => (int) $sync->getAttribute('zone_serial'),
                'status' => $sync->status->value,
                'lag_ms' => $sync->lag_ms,
                // External engines (docs/13 §3, §6): records they could not map, DS they publish.
                'warnings' => $sync->details['warnings'] ?? [],
                'ds' => $sync->details['ds'] ?? [],
            ])->values()),
        ];
    }
}
