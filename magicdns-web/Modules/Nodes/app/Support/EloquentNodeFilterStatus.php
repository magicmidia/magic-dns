<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Modules\Filtering\Contracts\NodeFilterStatus;
use Modules\Nodes\Models\Node;

/**
 * Nodes that reported a filter revision, ignored rules or an external driver sync (docs/16 C13).
 */
final readonly class EloquentNodeFilterStatus implements NodeFilterStatus
{
    public function forUser(User $user): array
    {
        return Node::query()->visibleTo($user)
            ->where(fn ($q) => $q->whereNotNull('filter_revision')->orWhereNotNull('filter_warnings')->orWhereNotNull('filter_sync'))
            ->orderBy('name')
            ->get()
            ->map(fn (Node $node): array => [
                'node_id' => $node->id,
                'node' => $node->name,
                'driver' => $node->driver_type,
                'revision' => $node->filter_revision ?? (isset($node->filter_sync['revision']) ? (int) $node->filter_sync['revision'] : null),
                'warnings' => array_map('strval', $node->filter_warnings ?? $node->filter_sync['warnings'] ?? []),
                'sync' => $node->filter_sync,
            ])->values()->all();
    }
}
