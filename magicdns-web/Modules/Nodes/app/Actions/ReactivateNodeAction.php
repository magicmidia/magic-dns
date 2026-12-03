<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Isolated;
use Modules\Nodes\States\Online;

final class ReactivateNodeAction
{
    /**
     * Aborts with 409 unless the node is isolated.
     */
    public function handle(Node $node): Node
    {
        abort_unless($node->status instanceof Isolated, 409, __('Invalid state transition.'));
        $node->forceFill(['isolation_reason' => null, 'isolated_at' => null, 'isolated_by' => null]);
        // Back to online; ReconcileNodeStateJob marks it offline/degraded again if the data says so.
        $node->status->transitionTo(Online::class);

        return $node;
    }
}
