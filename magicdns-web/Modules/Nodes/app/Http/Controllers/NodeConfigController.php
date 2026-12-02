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
use Modules\Nodes\Actions\ResolveNodeConfigAction;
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

        return $this->respond($request, __('Node configuration saved.'), $changed);
    }

    public function destroy(Request $request, string $section, ResolveNodeConfigAction $resolve): JsonResponse|RedirectResponse
    {
        [$type, $id] = $this->scope($request, write: true);
        NodeSetting::query()->where(['scope_type' => $type, 'scope_id' => $id, 'section' => $section])->first()?->delete();
        $changed = $resolve->handle($this->affectedNodes($type, $id));

        return $this->respond($request, __('Node configuration reset.'), $changed);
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
        $section = (string) $request->route('section');
        abort_unless(in_array($section, NodeConfigSchema::SECTIONS, true), 404);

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
