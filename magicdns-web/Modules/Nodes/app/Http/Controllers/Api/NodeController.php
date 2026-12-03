<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers\Api;

use Closure;
use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Query\Builder as QueryBuilderBase;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\AnonymousResourceCollection;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Nodes\Actions\FlushNodeCacheAction;
use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Actions\IsolateNodeAction;
use Modules\Nodes\Actions\ReactivateNodeAction;
use Modules\Nodes\Actions\UpdateNodeProfileAction;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Http\Resources\NodeResource;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Spatie\QueryBuilder\AllowedFilter;
use Spatie\QueryBuilder\QueryBuilder;

/**
 * Public API v1 nodes and sync status (docs/08). Same actions as the Topology page.
 */
final class NodeController
{
    /**
     * List nodes.
     */
    #[QueryParameter('filter[cluster]', description: 'Cluster ULID or name (comma-separated for several).', type: 'string')]
    #[QueryParameter('filter[status]', description: 'pending | online | degraded | offline | isolated | maintenance (comma-separated).', type: 'string')]
    #[QueryParameter('filter[name]', description: 'Partial, case-insensitive.', type: 'string')]
    #[QueryParameter('filter[driver]', description: 'Driver type (magic-dns, bind9, powerdns-auth…).', type: 'string')]
    #[QueryParameter('sort', description: '`name` (default), `status`, `last_heartbeat_at`, `created_at`; prefix `-` for descending.', type: 'string')]
    public function index(Request $request): AnonymousResourceCollection
    {
        $nodes = QueryBuilder::for(Node::query()->visibleTo($request->user()))
            ->allowedFilters(
                // Cluster by ULID or name.
                AllowedFilter::callback('cluster', fn (Builder $query, mixed $value) => $query->whereHas(
                    'cluster',
                    fn (Builder $cluster) => $cluster->whereIn('id', (array) $value)->orWhereIn('name', (array) $value),
                )),
                AllowedFilter::exact('status'),
                AllowedFilter::partial('name'),
                AllowedFilter::exact('driver', 'driver_type'),
            )
            ->allowedSorts('name', 'status', 'last_heartbeat_at', 'created_at')
            ->defaultSort('name')
            ->with(['cluster:id,name', 'nodeConfig:node_id,revision'])
            ->withCount($this->syncCounts())
            ->get();

        return NodeResource::collection($nodes);
    }

    public function show(Node $node): NodeResource
    {
        // shortcut: joins Zones' table directly for names/serials (no Zones read contract yet), like the Topology page.
        $node->load(['cluster:id,name', 'zoneSyncs' => fn (HasMany $query) => $query
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->orderBy('zones.name')
            ->select([
                'node_zone_sync.node_id', 'node_zone_sync.zone_id', 'zones.name as zone_name', 'node_zone_sync.synced_serial',
                'zones.serial as zone_serial', 'node_zone_sync.status', 'node_zone_sync.lag_ms', 'node_zone_sync.details',
            ]),
        ])->loadCount($this->syncCounts());

        return NodeResource::make($node);
    }

    public function resync(Node $node, ForceNodeResyncAction $resync): JsonResponse
    {
        $resync->handle($node);

        return response()->json(['message' => __('Resynchronization requested.')], 202);
    }

    public function flushCache(Node $node, Request $request, FlushNodeCacheAction $flush): JsonResponse
    {
        $data = $request->validate(['domain' => ['nullable', 'string', 'max:255']]);
        $flush->handle($node, $data['domain'] ?? null);

        return response()->json(['message' => __('Cache flush requested.')], 202);
    }

    /**
     * Label, location, environment, addresses and monitoring of a server (docs/16 C32).
     */
    public function updateProfile(Node $node, Request $request, UpdateNodeProfileAction $update): NodeResource
    {
        return NodeResource::make($update->handle($node, $request->only(['label', 'location', 'environment', 'ipv4', 'ipv6', 'monitoring']))->load('cluster:id,name'));
    }

    public function isolate(Node $node, Request $request, IsolateNodeAction $isolate): NodeResource
    {
        $reason = $request->validate(['reason' => ['nullable', 'string', 'max:255']])['reason'] ?? null;

        return NodeResource::make($isolate->handle($node, $reason, $request->user()?->getKey())->load('cluster:id,name')->loadCount($this->syncCounts()));
    }

    public function reactivate(Node $node, ReactivateNodeAction $reactivate): NodeResource
    {
        return NodeResource::make($reactivate->handle($node)->load('cluster:id,name')->loadCount($this->syncCounts()));
    }

    /**
     * Node health summary (docs/16 C16): status, heartbeat, worst sync lag, zones not synced, active alerts, config state.
     */
    #[QueryParameter('filter[cluster]', description: 'Cluster ULID.', type: 'string')]
    public function health(Request $request): JsonResponse
    {
        $cluster = $request->input('filter.cluster');
        $nodes = Node::query()->visibleTo($request->user())
            ->when(is_string($cluster) && $cluster !== '', fn (Builder $query) => $query->where('cluster_id', $cluster))
            ->with(['cluster:id,name', 'nodeConfig:node_id,revision'])
            ->withMax('zoneSyncs as max_lag_ms', 'lag_ms')
            ->withCount(['zoneSyncs as zones_pending' => fn (Builder $query) => $query->where('status', '!=', SyncStatus::Synced)])
            ->orderBy('name')
            ->get();

        return response()->json(['data' => $nodes->map(fn (Node $node): array => [
            'id' => $node->id,
            'name' => $node->name,
            'cluster' => $node->cluster?->name,
            'status' => $node->status->getValue(),
            'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601ZuluString(),
            'max_lag_ms' => $node->getAttribute('max_lag_ms') === null ? null : (int) $node->getAttribute('max_lag_ms'),
            'zones_pending' => (int) $node->getAttribute('zones_pending'),
            'alerts' => count($node->alerts ?? []),
            'config_state' => $node->configSummary()['state'],
        ])->values()]);
    }

    public function syncStatus(Request $request): JsonResponse
    {
        $zone = $request->input('filter.zone');

        // shortcut: reads Zones' table directly (no Zones read contract yet), like the Topology page.
        // Only the default view is served by nodes until split-horizon (Onda 10).
        $zones = DB::table('zones')
            ->join('views', 'views.id', '=', 'zones.view_id')
            ->where('views.name', 'default')
            ->when(is_string($zone) && $zone !== '', fn ($query) => $query->where(
                fn ($q) => $q->where('zones.id', strtolower((string) $zone))->orWhere('zones.name', rtrim(strtolower((string) $zone), '.').'.'),
            ))
            ->tap(fn (QueryBuilderBase $query) => TeamAccess::constrainZones($query, $request->user(), Permission::ZonesView, 'zones.id'))
            ->orderBy('zones.name')
            ->get(['zones.id', 'zones.name', 'zones.serial']);

        $syncs = NodeZoneSync::query()
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->whereIn('node_zone_sync.zone_id', $zones->pluck('id'))
            ->tap(fn (Builder $query) => TeamAccess::constrainClusters($query, $request->user(), Permission::NodesView, 'nodes.cluster_id'))
            ->orderBy('nodes.name')
            ->get(['node_zone_sync.zone_id', 'nodes.name as node_name', 'node_zone_sync.synced_serial', 'node_zone_sync.status', 'node_zone_sync.lag_ms'])
            ->groupBy('zone_id');

        return response()->json(['data' => $zones->map(fn (object $row): array => [
            'zone' => $row->name,
            'zone_serial' => (int) $row->serial,
            'nodes' => $syncs->get($row->id, collect())->map(fn (NodeZoneSync $sync): array => [
                'node' => $sync->getAttribute('node_name'),
                'synced_serial' => $sync->synced_serial,
                'status' => $sync->status->value,
                'lag_ms' => $sync->lag_ms,
            ])->values(),
        ])]);
    }

    /**
     * @return array<int|string, Closure|string>
     */
    private function syncCounts(): array
    {
        return [
            'zoneSyncs as zones_total',
            'zoneSyncs as zones_synced' => fn (Builder $query) => $query->where('status', SyncStatus::Synced),
        ];
    }
}
