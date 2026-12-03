<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Modules\Core\Contracts\ClusterScope;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;

/**
 * Cluster filter over the clusters visible to the user (nodes.view, global or team scope; docs/16 C14).
 */
final class EloquentClusterScope implements ClusterScope
{
    /** @var array<string, list<array{id: string, name: string}>> per-request memo (shared prop + controllers) */
    private array $options = [];

    public function options(User $user): array
    {
        return $this->options[$user->id] ??= Cluster::query()->visibleTo($user)->orderBy('name')->get(['id', 'name'])
            ->map(fn (Cluster $c): array => ['id' => $c->id, 'name' => $c->name])->values()->all();
    }

    public function selected(User $user, ?string $requested, bool $usePreference = true): ?string
    {
        $visible = array_column($this->options($user), 'id');

        if ($requested !== null) {
            $requested = strtolower(trim($requested));
            if ($requested === '' || $requested === 'all') {
                return null;
            }
            abort_unless(in_array($requested, $visible, true), 403, __('Cluster outside your scope.'));

            return $requested;
        }

        // A saved cluster the user lost access to (or that was deleted) silently falls back to all.
        $saved = $usePreference ? ($user->preferences['cluster_id'] ?? null) : null;

        return is_string($saved) && in_array($saved, $visible, true) ? $saved : null;
    }

    public function nodeIds(?string $clusterId): ?array
    {
        return $clusterId === null ? null : Node::query()->where('cluster_id', $clusterId)->pluck('id')->all();
    }
}
