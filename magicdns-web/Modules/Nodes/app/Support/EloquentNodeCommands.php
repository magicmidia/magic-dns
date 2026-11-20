<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Modules\Nodes\Actions\ForceNodeResyncAction;
use Modules\Nodes\Actions\IsolateNodeAction;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Nodes\Models\Node;

final readonly class EloquentNodeCommands implements NodeCommands
{
    public function __construct(private IsolateNodeAction $isolate, private ForceNodeResyncAction $resync) {}

    public function isolate(string $nodeId): void
    {
        $this->isolate->handle(Node::query()->findOrFail($nodeId));
    }

    public function resync(string $nodeId): void
    {
        $this->resync->handle(Node::query()->findOrFail($nodeId));
    }
}
