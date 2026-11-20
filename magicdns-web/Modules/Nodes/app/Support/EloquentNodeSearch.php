<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Models\Node;

final class EloquentNodeSearch implements NodeSearch
{
    public function search(User $user, string $term, int $limit): array
    {
        $nodes = Node::query()->visibleTo($user)
            ->whereLike('name', '%'.addcslashes($term, '%_\\').'%')
            ->orderByRaw('length(name)')
            ->orderBy('name')
            ->limit($limit)
            ->get(['id', 'name', 'status']);

        $manageable = Node::query()->visibleTo($user, Permission::NodesManage)->whereKey($nodes->modelKeys())->pluck('id')->all();

        return $nodes->map(fn (Node $node): array => [
            'id' => $node->id,
            'name' => $node->name,
            'status' => $node->status->getValue(),
            'manageable' => in_array($node->id, $manageable, true),
        ])->values()->all();
    }
}
