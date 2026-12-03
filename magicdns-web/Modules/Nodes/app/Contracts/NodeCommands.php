<?php

declare(strict_types=1);

namespace Modules\Nodes\Contracts;

use App\Models\User;

/**
 * Node operations other modules may trigger by node id (Incident Center quick actions).
 * Both abort with 404 for an unknown node, 403 when `$actor` cannot manage that node (NodePolicy, team scope)
 * and isolate with 409 on an invalid state transition.
 */
interface NodeCommands
{
    public function isolate(string $nodeId, User $actor, ?string $reason = null): void;

    public function resync(string $nodeId, User $actor): void;
}
