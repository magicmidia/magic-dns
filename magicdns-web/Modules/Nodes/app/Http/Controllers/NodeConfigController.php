<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Modules\Core\Enums\Permission;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Actions\FlushNodeCacheAction;
use Modules\Nodes\Actions\ResolveNodeConfigAction;
use Modules\Nodes\Events\NodeConfigSavedEvent;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\NamedAcl;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\NodeSetting;
use Modules\Nodes\Policies\NodePolicy;
use Modules\Nodes\Support\NodeConfigSchema;

/**
 * Node configuration managed by the Control Plane (docs/16 C6), Web and API v1. `scope` = global | cluster:{id} |
 * node:{id}; global needs settings.manage, a cluster/node scope nodes.manage on that cluster (team scopes apply).
 * Reads answer JSON on both; Web writes redirect back.
 */
final class NodeConfigController
{
    public function show(Request $request, string $section): JsonResponse
    {
        [$type, $id] = $this->scope($request, write: false);
        $setting = NodeSetting::query()->where(['scope_type' => $type, 'scope_id' => $id, 'section' => $section])->first();

        return response()->json(['data' => [
            'section' => $section,
            'scope' => $type === 'global' ? 'global' : $type.':'.$id,
            // null = not set at this scope (inherited from a wider one, or the node TOML).
            'config' => $setting?->config,
            'updated_at' => $setting?->updated_at?->toIso8601ZuluString(),
        ]]);
    }

    public function update(Request $request, string $section, ResolveNodeConfigAction $resolve): JsonResponse|RedirectResponse
    {
        [$type, $id] = $this->scope($request, write: true);
        $config = NodeConfigSchema::validate($section, $request->input('config'));

        NodeSetting::query()->updateOrCreate(
            ['scope_type' => $type, 'scope_id' => $id, 'section' => $section],
            ['config' => $config, 'updated_by' => $request->user()?->getKey()],
        );
        $changed = $resolve->handle($this->affectedNodes($type, $id));
        event(new NodeConfigSavedEvent($section, $type, $id));

        return $this->respond($request, __('Node configuration saved.'), $changed);
    }

    public function destroy(Request $request, string $section, ResolveNodeConfigAction $resolve): JsonResponse|RedirectResponse
    {
        [$type, $id] = $this->scope($request, write: true);
        NodeSetting::query()->where(['scope_type' => $type, 'scope_id' => $id, 'section' => $section])->first()?->delete();
        $changed = $resolve->handle($this->affectedNodes($type, $id));
        event(new NodeConfigSavedEvent($section, $type, $id));

        return $this->respond($request, __('Node configuration reset.'), $changed);
    }

    /**
     * Choices of the scope selector on the settings pages (docs/16 §6.3): clusters and magic-dnsd nodes the user may
     * view, each node with its configuration state (applied / pending / local).
     */
    public function scopes(Request $request): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $revisions = NodeConfig::query()->pluck('revision', 'node_id');

        return response()->json(['data' => [
            'clusters' => Cluster::query()->orderBy('name')->get(['id', 'name'])
                ->filter(fn (Cluster $c): bool => NodePolicy::allows($user, $c->id, Permission::NodesView))
                ->map(fn (Cluster $c): array => ['id' => $c->id, 'name' => $c->name])->values(),
            'nodes' => Node::query()->where('driver_type', DriverManager::NATIVE)->orderBy('name')->get()
                ->filter(fn (Node $n): bool => $user->can('view', $n))
                ->map(fn (Node $n): array => [
                    'id' => $n->id, 'name' => $n->name, 'cluster_id' => $n->cluster_id,
                    'state' => $n->configState((int) ($revisions[$n->id] ?? 0)),
                ])->values(),
        ]]);
    }

    /**
     * "Limpar cache" of M-CFG-RES: flushes the resolver cache (optionally one name) on every magic-dnsd node of the
     * scope that the user may manage, through the node command path (FlushNodeCacheAction).
     */
    public function flushCache(Request $request, FlushNodeCacheAction $flush): RedirectResponse
    {
        [$type, $id] = $this->scope($request, write: true);
        $domain = $request->validate(['domain' => ['nullable', 'string', 'max:255']])['domain'] ?? null;
        $nodes = Node::query()->where('driver_type', DriverManager::NATIVE)
            ->when($type === 'cluster', fn ($q) => $q->where('cluster_id', $id))
            ->when($type === 'node', fn ($q) => $q->whereKey($id))
            ->get()->filter(fn (Node $n): bool => $request->user()?->can('manage', $n) ?? false);
        foreach ($nodes as $node) {
            $flush->handle($node, $domain);
        }

        return back()->with('success', __('Cache flush requested on :count servers.', ['count' => (string) $nodes->count()]));
    }

    /**
     * Effective configuration of a node: per section the value and its origin, plus the revision state.
     */
    public function node(Node $node): JsonResponse
    {
        return response()->json(['data' => self::effective($node)]);
    }

    /**
     * @return array{node_id: string, applicable: bool, revision: int, applied_revision: int, state: string, sections: array<string, array{source: string, config: array<string, mixed>|null}>}
     */
    public static function effective(Node $node): array
    {
        $sources = [];
        $config = $node->isExternal() ? [] : ResolveNodeConfigAction::resolve(
            $node,
            NodeSetting::query()->get()->groupBy(fn (NodeSetting $s): string => $s->scope_type.':'.$s->scope_id)->all(),
            NamedAcl::query()->pluck('cidrs', 'name')->all(),
            $sources,
        );
        $revision = (int) NodeConfig::query()->whereKey($node->id)->value('revision');

        $sections = [];
        foreach (NodeConfigSchema::SECTIONS as $section) {
            $sections[$section] = ['source' => $sources[$section] ?? 'toml', 'config' => $config[$section] ?? null];
        }

        return [
            'node_id' => $node->id,
            'applicable' => ! $node->isExternal(),
            'revision' => $revision,
            'applied_revision' => $node->applied_config_revision,
            'state' => $node->configState($revision),
            'sections' => $sections,
        ];
    }

    /**
     * @return array{0: string, 1: string} [scope_type, scope_id ('' for global)]
     */
    private function scope(Request $request, bool $write): array
    {
        /** @var User $user */
        $user = $request->user();
        $scope = (string) $request->query('scope', $request->input('scope', 'global'));
        $section = $request->route('section');
        abort_unless($section === null || in_array($section, NodeConfigSchema::SECTIONS, true), 404);

        if ($scope === 'global') {
            abort_unless($write ? $user->checkPermissionTo(Permission::SettingsManage->value) : $user->can(Permission::NodesView->value), 403);

            return ['global', ''];
        }

        [$type, $id] = array_pad(explode(':', $scope, 2), 2, '');
        $id = strtolower($id);
        $permission = $write ? Permission::NodesManage : Permission::NodesView;

        if ($type === 'cluster') {
            abort_unless(Cluster::query()->whereKey($id)->exists(), 404);
            abort_unless(NodePolicy::allows($user, $id, $permission), 403);

            return ['cluster', $id];
        }

        if ($type === 'node') {
            $node = Node::query()->findOrFail($id);
            abort_if($node->isExternal(), 422, __('Node configuration only applies to magic-dnsd nodes.'));
            Gate::authorize($write ? 'manage' : 'view', $node);

            return ['node', $id];
        }

        abort(422, __('Invalid scope.'));
    }

    /**
     * @return list<string>|null
     */
    private function affectedNodes(string $type, string $id): ?array
    {
        return match ($type) {
            'global' => null,
            'cluster' => Node::query()->where('cluster_id', $id)->where('driver_type', DriverManager::NATIVE)->pluck('id')->all(),
            default => [$id],
        };
    }

    /**
     * @param  list<string>  $changed
     */
    private function respond(Request $request, string $message, array $changed): JsonResponse|RedirectResponse
    {
        if ($request->is('api/*')) {
            return response()->json(['message' => $message, 'changed_nodes' => $changed]);
        }

        return back()->with('success', $message);
    }
}
