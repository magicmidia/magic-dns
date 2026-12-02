<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers\Api;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Modules\Core\Enums\Permission;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Actions\CreateExternalNodeAction;
use Modules\Nodes\Actions\ImportNodeZonesAction;
use Modules\Nodes\Actions\LinkNodeZonesAction;
use Modules\Nodes\Actions\UpdateExternalNodeAction;
use Modules\Nodes\Http\Controllers\DriverController;
use Modules\Nodes\Http\Requests\StoreExternalNodeRequest;
use Modules\Nodes\Http\Requests\UpdateExternalNodeRequest;
use Modules\Nodes\Http\Resources\NodeResource;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;
use Modules\Nodes\Support\ZoneLookup;

/**
 * External nodes in the public API v1 (docs/08, docs/13 §4).
 */
final class ExternalNodeController
{
    public function store(StoreExternalNodeRequest $request, CreateExternalNodeAction $create): JsonResponse
    {
        /** @var array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>} $data */
        $data = $request->validated();
        $cluster = isset($data['cluster_id']) ? Cluster::query()->findOrFail($data['cluster_id']) : null;
        Gate::authorize('register', [Node::class, $cluster]);

        $node = $create->handle($data)->refresh()->load('cluster:id,name')->loadCount([
            'zoneSyncs as zones_total', 'zoneSyncs as zones_synced' => fn ($q) => $q->where('status', 'synced'),
        ]);

        return NodeResource::make($node)->response()->setStatusCode(201);
    }

    public function update(UpdateExternalNodeRequest $request, Node $node, UpdateExternalNodeAction $update): NodeResource
    {
        $node = DriverController::runUpdate($request, $node, $update)->load('cluster:id,name')->loadCount([
            'zoneSyncs as zones_total', 'zoneSyncs as zones_synced' => fn ($q) => $q->where('status', 'synced'),
        ]);

        return NodeResource::make($node);
    }

    public function test(Node $node, NodeDriver $nodeDriver): JsonResponse
    {
        return response()->json(['data' => DriverController::runTest($node, $nodeDriver)]);
    }

    public function zones(Node $node): JsonResponse
    {
        // shortcut: joins Zones' table directly for names/serials (no Zones read contract yet), like the Topology page.
        $rows = NodeZoneSync::query()
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->where('node_zone_sync.node_id', $node->id)
            ->orderBy('zones.name')
            ->get([
                'node_zone_sync.zone_id', 'zones.name as zone_name', 'zones.type as zone_type', 'zones.serial as zone_serial',
                'node_zone_sync.synced_serial', 'node_zone_sync.status', 'node_zone_sync.last_error', 'node_zone_sync.synced_at', 'node_zone_sync.details',
            ]);

        return response()->json(['data' => $rows->map(fn (NodeZoneSync $s): array => [
            'zone_id' => $s->zone_id,
            'zone' => $s->getAttribute('zone_name'),
            'type' => $s->getAttribute('zone_type'),
            'zone_serial' => (int) $s->getAttribute('zone_serial'),
            'synced_serial' => $s->synced_serial,
            'status' => $s->status->value,
            'last_error' => $s->last_error,
            'synced_at' => $s->synced_at?->toIso8601ZuluString(),
            'ds' => $s->details['ds'] ?? [],
            'warnings' => $s->details['warnings'] ?? [],
        ])->values()]);
    }

    public function updateZones(Node $node, Request $request, LinkNodeZonesAction $link): JsonResponse
    {
        $data = $request->validate(['zones' => ['present', 'array', 'max:1000'], 'zones.*' => ['string', 'max:255']]);
        /** @var User $user */
        $user = $request->user();
        $link->handle($node, ZoneLookup::resolve($user, array_values($data['zones'])), $user);

        return $this->zones($node);
    }

    public function import(Node $node, Request $request, ImportNodeZonesAction $import): JsonResponse
    {
        $data = $request->validate([
            'zones' => ['nullable', 'array', 'max:1000'], 'zones.*' => ['string', 'max:255'],
            'link' => ['boolean'], 'dry_run' => ['boolean'],
        ]);
        /** @var User $user */
        $user = $request->user();

        try {
            if ($data['dry_run'] ?? false) {
                return response()->json(['data' => $import->preview($node)]);
            }

            // New zones belong to no team scope yet (ZonePolicy::create).
            abort_unless($user->checkPermissionTo(Permission::ZonesManage->value), 403);

            return response()->json(['data' => $import->handle($node, isset($data['zones']) ? array_values($data['zones']) : null, (bool) ($data['link'] ?? false), $user->id)]);
        } catch (DriverException $e) {
            return response()->json(['message' => $e->getMessage()], 502);
        }
    }
}
