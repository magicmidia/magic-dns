<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use App\Models\User;
use Illuminate\Support\Facades\Gate;
use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Actions\IsolateNodeAction;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Nodes\Models\Node;

final readonly class EloquentNodeCommands implements NodeCommands
{
    public function __construct(private IsolateNodeAction $isolate, private ForceNodeResyncAction $resync) {}

    public function isolate(string $nodeId, User $actor, ?string $reason = null): void
    {
        $this->isolate->handle($this->authorized($nodeId, $actor), $reason, (string) $actor->getKey());
    }

    public function resync(string $nodeId, User $actor): void
    {
        $this->resync->handle($this->authorized($nodeId, $actor));
    }

    private function authorized(string $nodeId, User $actor): Node
    {
        $node = Node::query()->findOrFail($nodeId);
        Gate::forUser($actor)->authorize('manage', $node);

        return $node;
    }
}
