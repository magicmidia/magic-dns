<?php

declare(strict_types=1);

namespace Modules\Nodes\Events;

/**
 * Fired after every heartbeat (docs/16 C11). Telemetry turns `alerts` into incidents; an alert absent from both this
 * and the previous heartbeat resolves its incident ("after 2 heartbeats without it").
 *
 * @phpstan-type NodeAlert array{kind: string, severity: string, subject: string, message: string, since_unix: int}
 */
final readonly class NodeHeartbeatRecordedEvent
{
    /**
     * @param  list<NodeAlert>  $alerts
     * @param  list<NodeAlert>  $previousAlerts
     */
    public function __construct(public string $nodeId, public string $nodeName, public array $alerts, public array $previousAlerts) {}
}
