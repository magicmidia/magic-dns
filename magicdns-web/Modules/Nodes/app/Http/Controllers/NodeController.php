<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Actions\IssueRegistrationTokenAction;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Isolated;
use Modules\Nodes\States\Online;

final class NodeController
{
    public function index(Request $request): Response
    {
        // shortcut: joins Zones' table directly for names/serials (no Zones read contract yet).
        $syncs = NodeZoneSync::query()
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->orderBy('zones.name')
            ->get([
                'node_zone_sync.node_id', 'node_zone_sync.zone_id', 'zones.name as zone_name', 'node_zone_sync.synced_serial',
                'zones.serial as master_serial', 'node_zone_sync.status', 'node_zone_sync.lag_ms',
            ])
            ->groupBy('node_id');

        $nodes = Node::query()->with('cluster:id,name')->orderBy('name')->get()->map(fn (Node $node): array => [
            'id' => $node->id,
            'name' => $node->name,
            'cluster' => $node->cluster?->name,
            'role' => $node->role,
            'driver_type' => $node->driver_type,
            'version' => $node->version,
            'ipv4' => $node->ipv4,
            'ipv6' => $node->ipv6,
            'status' => $node->status->getValue(),
            'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601String(),
            'zones' => $syncs->get($node->id, collect())->map(fn (NodeZoneSync $sync): array => [
                'zone_id' => $sync->zone_id,
                'zone_name' => $sync->getAttribute('zone_name'),
                'synced_serial' => $sync->synced_serial,
                'master_serial' => (int) $sync->getAttribute('master_serial'),
                'status' => $sync->status->value,
                'lag_ms' => $sync->lag_ms,
            ])->values(),
        ]);

        return Inertia::render('Nodes::Topology', [
            'nodes' => $nodes,
            'clusters' => Cluster::query()->withCount('nodes')->orderBy('name')->get()->map(fn (Cluster $cluster): array => [
                'id' => $cluster->id,
                'name' => $cluster->name,
                'description' => $cluster->description,
                'nodes_count' => $cluster->nodes_count,
            ]),
            'can' => ['manage' => $request->user()?->can(Permission::NodesManage->value) ?? false],
        ]);
    }

    public function storeToken(Request $request, IssueRegistrationTokenAction $issue): RedirectResponse
    {
        $data = $request->validate([
            'name' => ['nullable', 'string', 'max:100', 'regex:'.Node::NAME_PATTERN, 'unique:nodes,name'],
            'cluster_id' => ['nullable', 'string', 'exists:clusters,id'],
        ]);

        $registration = $issue->handle($data['name'] ?? null, $data['cluster_id'] ?? null, $request->user()?->getKey());

        Inertia::flash('registration', [
            'token' => $registration['token'],
            'expires_at' => $registration['expires_at']->toIso8601String(),
        ]);

        return back();
    }

    public function resync(Node $node, ForceNodeResyncAction $resync): RedirectResponse
    {
        $resync->handle($node);

        return back()->with('success', __('Resynchronization requested.'));
    }

    public function isolate(Node $node): RedirectResponse
    {
        abort_unless($node->status->canTransitionTo(Isolated::class), 409);
        $node->status->transitionTo(Isolated::class);

        return back()->with('success', __('Node isolated.'));
    }

    public function reactivate(Node $node): RedirectResponse
    {
        abort_unless($node->status instanceof Isolated, 409);
        // Back to online; ReconcileNodeStateJob marks it offline/degraded again if the data says so.
        $node->status->transitionTo(Online::class);

        return back()->with('success', __('Node reactivated.'));
    }
}
