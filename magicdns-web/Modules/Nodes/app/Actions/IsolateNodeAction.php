<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Isolated;

final class IsolateNodeAction
{
    /**
     * Aborts with 409 when the current state cannot move to isolated.
     */
    public function handle(Node $node): Node
    {
        abort_unless($node->status->canTransitionTo(Isolated::class), 409, __('Invalid state transition.'));
        $node->status->transitionTo(Isolated::class);

        return $node;
    }
}
