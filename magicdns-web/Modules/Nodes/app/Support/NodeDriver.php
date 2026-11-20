<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Illuminate\Queue\Middleware\WithoutOverlapping;
use Modules\Drivers\Contracts\DnsEngineDriverInterface;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Models\Node;

/**
 * Node row → engine. `write: true` goes through DriverManager's guard (only `managed` nodes write).
 */
final readonly class NodeDriver
{
    public function __construct(private DriverManager $drivers) {}

    /**
     * @throws DriverException
     */
    public function for(Node $node, bool $write = false): DnsEngineDriverInterface
    {
        return $this->drivers->for(self::connection($node), $write);
    }

    public static function connection(Node $node): DriverConnection
    {
        return new DriverConnection(
            driverType: $node->driver_type,
            nodeId: $node->id,
            endpoint: $node->endpoint,
            credentials: $node->credentials_encrypted ?? [],
            syncMode: $node->sync_mode,
            state: [
                'status' => $node->status->getValue(),
                'version' => $node->version,
                'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601String(),
                'cache_stats' => $node->cache_stats,
            ],
        );
    }

    /**
     * Job middleware shared by every driver write job (push, delete, filters): one write per node at a time, since
     * the engines diff against the server's current state. A busy node puts the job back in 15 s (not a failure:
     * the jobs bound exceptions, not attempts); the lock expires after 10 min if a worker dies holding it.
     */
    public static function writeLock(string $nodeId): WithoutOverlapping
    {
        return (new WithoutOverlapping('driver-node:'.$nodeId))->shared()->releaseAfter(15)->expireAfter(600);
    }

    /**
     * Capability matrix of the node's driver (empty when the driver is not available any more).
     *
     * @return array<string, bool>
     */
    public function capabilities(Node $node): array
    {
        return $this->drivers->available($node->driver_type) ? $this->drivers->definition($node->driver_type)->capabilities()->toArray() : [];
    }
}
