<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Carbon\CarbonInterface;
use Modules\Core\Contracts\DigestSection;
use Modules\Nodes\Models\Node;

/**
 * Weekly digest: nodes the user can see that are offline or degraded now.
 */
final class NodesDownDigest implements DigestSection
{
    public function sections(User $user, CarbonInterface $from, CarbonInterface $to): array
    {
        $down = Node::query()->visibleTo($user)->whereIn('status', ['offline', 'degraded'])->orderBy('name')->get(['name', 'status']);
        if ($down->isEmpty()) {
            return [];
        }

        return [[
            'title' => __('Nodes down: :count', ['count' => (string) $down->count()]),
            'lines' => $down->map(fn (Node $node): string => $node->name.' · '.__('node.'.$node->getRawOriginal('status')))->values()->all(),
            'url' => url('/topology'),
        ]];
    }
}
