<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Modules\Nodes\Events\NodeIsolatedEvent;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Isolated;

final class IsolateNodeAction
{
    /**
     * Aborts with 409 when the current state cannot move to isolated. The reason is audited (activity log, node
     * resource) and added to the node's open incidents (docs/16 C5).
     */
    public function handle(Node $node, ?string $reason = null, ?string $userId = null): Node
    {
        abort_unless($node->status->canTransitionTo(Isolated::class), 409, __('Invalid state transition.'));
        $reason = $reason === null || trim($reason) === '' ? null : trim($reason);

        // transitionTo() saves the model, so the reason lands in the same activity entry as the status change.
        $node->forceFill(['isolation_reason' => $reason, 'isolated_at' => now(), 'isolated_by' => $userId]);
        $node->status->transitionTo(Isolated::class);

        event(new NodeIsolatedEvent($node->id, $reason, $userId));

        return $node;
    }
}
