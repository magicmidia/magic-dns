<?php

declare(strict_types=1);

namespace Modules\Nodes\Contracts;

/**
 * Node operations other modules may trigger by node id (Incident Center quick actions).
 * Both abort with 404 for an unknown node; isolate aborts with 409 on an invalid state transition.
 */
interface NodeCommands
{
    public function isolate(string $nodeId): void;

    public function resync(string $nodeId): void;
}
