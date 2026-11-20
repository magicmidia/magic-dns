<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Actions\CreateExternalNodeAction;
use Modules\Nodes\Actions\ImportNodeZonesAction;
use Modules\Nodes\Actions\LinkNodeZonesAction;
use Modules\Nodes\Http\Requests\StoreExternalNodeRequest;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Policies\NodePolicy;
use Modules\Nodes\Support\NodeDriver;
use Modules\Nodes\Support\ZoneLookup;

/**
 * Tela 4 "Drivers & Integrações" (docs/04, docs/13 §4) and the driver actions of the node drawer.
 */
final class DriverController
{
    public function index(Request $request, DriverManager $drivers, NodeDriver $nodeDriver): Response
    {
        /** @var User $user */
        $user = $request->user();
        $canManage = $user->can(Permission::NodesManage->value);

        return Inertia::render('Nodes::Drivers', [
            'drivers' => $drivers->catalog(),
            'nodes' => Node::query()->visibleTo($user)->external()->with('cluster:id,name')->withCount('zoneSyncs')->orderBy('name')->get()
                ->map(fn (Node $node): array => [
                    'id' => $node->id,
                    'name' => $node->name,
                    'cluster' => $node->cluster?->name,
                    'driver_type' => $node->driver_type,
                    'sync_mode' => $node->sync_mode,
                    'endpoint' => $node->endpoint,
                    'status' => $node->status->getValue(),
                    'version' => $node->version,
                    'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601String(),
                    'zones_count' => (int) $node->getAttribute('zone_syncs_count'),
                    'capabilities' => $nodeDriver->capabilities($node),
                    'manageable' => NodePolicy::allows($user, $node->cluster_id, Permission::NodesManage),
                ]),
            'clusters' => $canManage ? Cluster::query()->visibleTo($user, Permission::NodesManage)->orderBy('name')->get(['id', 'name']) : [],
            'zones' => $canManage ? ZoneLookup::visible($user, Permission::ZonesManage) : [],
            'can' => [
                'manage' => $canManage,
                'importZones' => $user->checkPermissionTo(Permission::ZonesManage->value),
            ],
        ]);
    }

    public function store(StoreExternalNodeRequest $request, CreateExternalNodeAction $create): RedirectResponse
    {
        /** @var array{name: string, cluster_id?: string|null, driver_type: string, sync_mode: string, endpoint?: string|null, credentials?: array<string, mixed>} $data */
        $data = $request->validated();
        $cluster = isset($data['cluster_id']) ? Cluster::query()->findOrFail($data['cluster_id']) : null;
        Gate::authorize('register', [Node::class, $cluster]);

        $node = $create->handle($data);
        Inertia::flash('createdNode', ['id' => $node->id, 'name' => $node->name]);

        return back()->with('success', __('Node :name added.', ['name' => $node->name]));
    }

    public function test(Node $node, NodeDriver $nodeDriver): RedirectResponse
    {
        Inertia::flash('driverTest', ['node_id' => $node->id, ...self::runTest($node, $nodeDriver)]);

        return back();
    }

    public function updateZones(Node $node, Request $request, LinkNodeZonesAction $link): RedirectResponse
    {
        $data = $request->validate(['zones' => ['present', 'array', 'max:1000'], 'zones.*' => ['string', 'max:255']]);
        /** @var User $user */
        $user = $request->user();
        $link->handle($node, ZoneLookup::resolve($user, array_values($data['zones'])), $user);

        return back()->with('success', __('Linked zones updated.'));
    }

    public function import(Node $node, ImportNodeZonesAction $import, Request $request): Response
    {
        try {
            $zones = $import->preview($node);
            $error = null;
        } catch (DriverException $e) {
            $zones = [];
            $error = $e->getMessage();
        }

        /** @var User $user */
        $user = $request->user();

        return Inertia::render('Nodes::DriverImport', [
            'node' => ['id' => $node->id, 'name' => $node->name, 'driver_type' => $node->driver_type, 'sync_mode' => $node->sync_mode],
            'zones' => $zones,
            'error' => $error,
            'canImport' => $user->checkPermissionTo(Permission::ZonesManage->value),
        ]);
    }

    public function storeImport(Node $node, Request $request, ImportNodeZonesAction $import): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        // New zones belong to no team scope yet (ZonePolicy::create).
        abort_unless($user->checkPermissionTo(Permission::ZonesManage->value), 403);
        $data = $request->validate(['zones' => ['required', 'array', 'min:1', 'max:1000'], 'zones.*' => ['string', 'max:255'], 'link' => ['boolean']]);

        try {
            $outcome = $import->handle($node, array_values($data['zones']), (bool) ($data['link'] ?? false), $user->id);
        } catch (DriverException $e) {
            return back()->withErrors(['zones' => $e->getMessage()]);
        }

        Inertia::flash('importResult', $outcome);

        return back()->with('success', __(':count zones imported.', ['count' => (string) count($outcome['created'])]));
    }

    /**
     * @return array{ok: bool, version: string|null, message: string, latency_ms: int|null, capabilities: array<string, bool>}
     */
    public static function runTest(Node $node, NodeDriver $nodeDriver): array
    {
        try {
            $result = $nodeDriver->for($node)->testConnection()->toArray();
        } catch (DriverException $e) {
            $result = ['ok' => false, 'version' => null, 'message' => $e->getMessage(), 'latency_ms' => null];
        }

        /** @var array{ok: bool, version: string|null, message: string, latency_ms: int|null} $result */
        return [...$result, 'capabilities' => $nodeDriver->capabilities($node)];
    }
}
