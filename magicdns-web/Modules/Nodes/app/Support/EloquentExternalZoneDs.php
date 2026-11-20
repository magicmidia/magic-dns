<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Modules\Core\Contracts\ExternalZoneDs;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;

final class EloquentExternalZoneDs implements ExternalZoneDs
{
    public function forZone(string $zoneId, User $user): array
    {
        return NodeZoneSync::query()
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->where('node_zone_sync.zone_id', $zoneId)
            ->whereIn('node_zone_sync.node_id', Node::query()->visibleTo($user)->select('nodes.id'))
            ->orderBy('nodes.name')
            ->get(['nodes.name as node_name', 'node_zone_sync.details'])
            ->filter(fn (NodeZoneSync $sync): bool => ($sync->details['ds'] ?? []) !== [])
            ->map(fn (NodeZoneSync $sync): array => ['node' => (string) $sync->getAttribute('node_name'), 'ds' => $sync->details['ds'] ?? []])
            ->values()->all();
    }
}
