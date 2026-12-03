<?php

declare(strict_types=1);

namespace Modules\Nodes\Events;

/**
 * A node was isolated (docs/16 C5); Telemetry adds "Nó isolado: <motivo>" to the node's open incidents.
 */
final readonly class NodeIsolatedEvent
{
    public function __construct(public string $nodeId, public ?string $reason, public ?string $userId) {}
}
