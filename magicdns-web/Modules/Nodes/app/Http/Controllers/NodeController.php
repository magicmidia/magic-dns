<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Actions\FlushNodeCacheAction;
use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Actions\IsolateNodeAction;
use Modules\Nodes\Actions\IssueRegistrationTokenAction;
use Modules\Nodes\Actions\ReactivateNodeAction;
use Modules\Nodes\Actions\UpdateNodeProfileAction;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Policies\NodePolicy;
use Modules\Nodes\States\Maintenance;
use Modules\Nodes\States\Online;
use Modules\Nodes\Support\NodeDetail;
use Modules\Nodes\Support\NodeDriver;
use Modules\Nodes\Support\ZoneLookup;

final class NodeController
{
    public function index(Request $request, NodeDriver $nodeDriver, ClusterScope $clusters): Response
    {
        /** @var User $user */
        $user = $request->user();
        // Global cluster filter (docs/16 C14): `?cluster=` wins over the saved preference; out of scope = 403.
        $requested = $request->query('cluster');
        $clusterId = (string) $clusters->selected($user, is_string($requested) ? $requested : null);
        $nodes = Node::query()->visibleTo($user)->with(['cluster:id,name', 'nodeConfig:node_id,revision'])
            ->when($clusterId !== '', fn ($q) => $q->where('cluster_id', $clusterId))
            ->orderBy('name')
            ->get();

        // shortcut: joins Zones' table directly for names/serials (no Zones read contract yet).
        $syncs = NodeZoneSync::query()
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->whereIn('node_zone_sync.node_id', $nodes->modelKeys())
            ->orderBy('zones.name')
            ->get([
                'node_zone_sync.node_id', 'node_zone_sync.zone_id', 'zones.name as zone_name', 'node_zone_sync.synced_serial',
                'zones.serial as master_serial', 'node_zone_sync.status', 'node_zone_sync.lag_ms', 'node_zone_sync.last_error', 'node_zone_sync.details', 'node_zone_sync.synced_at',
            ])
            ->groupBy('node_id');

        $rows = $nodes->map(fn (Node $node): array => [
            'id' => $node->id,
            'name' => $node->name,
            'cluster' => $node->cluster?->name,
            'role' => $node->role,
            'driver_type' => $node->driver_type,
            'external' => $node->isExternal(),
            'sync_mode' => $node->sync_mode,
            'endpoint' => $node->endpoint,
            'capabilities' => $nodeDriver->capabilities($node),
            'version' => $node->version,
            'ipv4' => $node->ipv4,
            'ipv6' => $node->ipv6,
            'status' => $node->status->getValue(),
            'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601String(),
            'cache' => $node->cacheSummary(),
            // docs/16 C5/C6/C11/C13 (drawer): isolation reason, config state, heartbeat metrics/alerts, filter sync.
            'isolation' => $node->isolated_at === null ? null : [
                'reason' => $node->isolation_reason, 'isolated_at' => $node->isolated_at->toIso8601String(), 'isolated_by' => $node->isolated_by,
            ],
            'config' => $node->configSummary(),
            'metrics' => $node->metrics,
            'alerts' => $node->alerts ?? [],
            'filter' => ['revision' => $node->filter_revision, 'warnings' => $node->filter_warnings ?? [], 'sync' => $node->filter_sync],
            'manageable' => NodePolicy::allows($user, $node->cluster_id, Permission::NodesManage),
            'zones' => $syncs->get($node->id, collect())->map(fn (NodeZoneSync $sync): array => [
                'zone_id' => $sync->zone_id,
                'zone_name' => $sync->getAttribute('zone_name'),
                'synced_serial' => $sync->synced_serial,
                'master_serial' => (int) $sync->getAttribute('master_serial'),
                'status' => $sync->status->value,
                'lag_ms' => $sync->lag_ms,
                // Last time the node confirmed the master serial (animated topology edges).
                'synced_at' => $sync->synced_at?->toIso8601ZuluString(),
                'last_error' => $sync->last_error,
                'ds' => $sync->details['ds'] ?? [],
                'warnings' => $sync->details['warnings'] ?? [],
            ])->values(),
        ]);

        return Inertia::render('Nodes::Topology', [
            'nodes' => $rows,
            'clusters' => Cluster::query()->visibleTo($user)->withCount('nodes')->orderBy('name')->get()->map(fn (Cluster $cluster): array => [
                'id' => $cluster->id,
                'name' => $cluster->name,
                'description' => $cluster->description,
                'default_ttl' => $cluster->default_ttl,
                'anycast_ipv4' => $cluster->anycast_ipv4,
                'anycast_ipv6' => $cluster->anycast_ipv6,
                'nodes_count' => $cluster->nodes_count,
                // Token dialog: only clusters the user may register nodes into (NodePolicy::register).
                'registrable' => NodePolicy::allows($user, $cluster->id, Permission::NodesManage),
            ]),
            // Drawer: zones an external managed node may be linked to (docs/13 §4).
            'linkableZones' => $user->can(Permission::NodesManage->value) ? ZoneLookup::visible($user, Permission::ZonesManage) : [],
            'filters' => ['cluster' => $clusterId],
            // Add-node wizard (docs/16 C19): replace <TOKEN> with the token flashed in `registration`.
            'installCommand' => InstallController::command(),
            'can' => [
                'manage' => $user->can(Permission::NodesManage->value),
                'manageClusters' => $user->can('create', Cluster::class),
                'registerUnassigned' => NodePolicy::allows($user, null, Permission::NodesManage),
            ],
        ]);
    }

    /**
     * Server detail (M-SRV, docs/16 C32).
     */
    public function show(Request $request, Node $node, NodeDetail $detail): Response
    {
        /** @var User $user */
        $user = $request->user();

        return Inertia::render('Nodes::Show', [
            'node' => $detail->for($node),
            'environments' => UpdateNodeProfileAction::ENVIRONMENTS,
            // Picker of the Transferência step (same list as Filtering's AXFR source).
            'tsigKeys' => DB::table('tsig_keys')->orderBy('name')->pluck('name'),
            'can' => ['manage' => NodePolicy::allows($user, $node->cluster_id, Permission::NodesManage)],
        ]);
    }

    public function updateProfile(Request $request, Node $node, UpdateNodeProfileAction $update): RedirectResponse
    {
        $update->handle($node, $request->only(UpdateNodeProfileAction::FIELDS), $request->user()?->getKey());

        return back()->with('success', __('Server updated.'));
    }

    public function storeToken(Request $request, IssueRegistrationTokenAction $issue): RedirectResponse
    {
        $data = $request->validate([
            'name' => ['nullable', 'string', 'max:100', 'regex:'.Node::NAME_PATTERN, 'unique:nodes,name'],
            'cluster_id' => ['nullable', 'string', 'exists:clusters,id'],
        ]);

        $cluster = isset($data['cluster_id']) ? Cluster::query()->findOrFail($data['cluster_id']) : null;
        Gate::authorize('register', [Node::class, $cluster]);

        $registration = $issue->handle($data['name'] ?? null, $data['cluster_id'] ?? null, $request->user()?->getKey());

        Inertia::flash('registration', [
            'token' => $registration['token'],
            'install_command' => InstallController::command($registration['token'], $data['name'] ?? null),
            'expires_at' => $registration['expires_at']->toIso8601String(),
        ]);

        return back();
    }

    public function resync(Node $node, ForceNodeResyncAction $resync): RedirectResponse
    {
        $resync->handle($node);

        return back()->with('success', __('Resynchronization requested.'));
    }

    public function flushCache(Node $node, Request $request, FlushNodeCacheAction $flush): RedirectResponse
    {
        $data = $request->validate(['domain' => ['nullable', 'string', 'max:255']]);
        $flush->handle($node, $data['domain'] ?? null);

        return back()->with('success', __('Cache flush requested.'));
    }

    public function isolate(Node $node, Request $request, IsolateNodeAction $isolate): RedirectResponse
    {
        $reason = $request->validate(['reason' => ['nullable', 'string', 'max:255']])['reason'] ?? null;
        $isolate->handle($node, $reason, $request->user()?->getKey());

        return back()->with('success', __('Node isolated.'));
    }

    public function reactivate(Node $node, ReactivateNodeAction $reactivate): RedirectResponse
    {
        $reactivate->handle($node);

        return back()->with('success', __('Node reactivated.'));
    }

    public function startMaintenance(Node $node): RedirectResponse
    {
        abort_unless($node->status->canTransitionTo(Maintenance::class), 409);
        $node->status->transitionTo(Maintenance::class);

        return back()->with('success', __('Node in maintenance.'));
    }

    public function endMaintenance(Node $node): RedirectResponse
    {
        abort_unless($node->status instanceof Maintenance, 409);
        // Same as reactivate: ReconcileNodeStateJob corrects it to offline/degraded if needed.
        $node->status->transitionTo(Online::class);

        return back()->with('success', __('Maintenance ended.'));
    }

    public function destroy(Node $node): RedirectResponse
    {
        // node_zone_sync cascades; the name is freed so a lost node can re-register with a new token.
        $node->delete();
        // From the server's own page, back() would be a 404: go to the server list instead.
        $fromDetail = str_starts_with(url()->previous(), route('nodes.show', $node->id));

        return ($fromDetail ? to_route('drivers.index') : back())->with('success', __('Node removed.'));
    }
}
