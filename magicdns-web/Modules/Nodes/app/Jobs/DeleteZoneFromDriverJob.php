<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Log;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\NodeDriver;
use Throwable;

/**
 * Zone deleted or unlinked → remove it from the external managed node. Carries the name: the zone/link may already be
 * gone. Idempotent (engines treat a missing zone as success). Final failure → node activity log + warning log.
 */
final class DeleteZoneFromDriverJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 5;

    public function __construct(public readonly string $nodeId, public readonly string $zoneName, public readonly string $zoneType)
    {
        $this->onQueue('sync-high-priority');
    }

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return [10, 30, 60, 120, 300];
    }

    public function handle(NodeDriver $nodeDriver): void
    {
        $node = Node::query()->find($this->nodeId);
        if ($node === null) {
            return;
        }

        try {
            $driver = $nodeDriver->for($node, write: true);
            $result = in_array($this->zoneType, ['forward', 'stub'], true)
                ? ($driver instanceof ForwardingDriverInterface ? $driver->deleteForwardZone($this->zoneName) : null)
                : ($driver instanceof AuthoritativeDriverInterface ? $driver->deleteZone($this->zoneName) : null);
        } catch (DriverException $e) {
            if (! $e->retryable) {
                $this->fail($e);

                return;
            }

            throw $e;
        }

        if ($result !== null && ! $result->ok) {
            $this->fail(new DriverException($result->message, retryable: false));
        }
    }

    public function failed(?Throwable $e): void
    {
        $message = $e instanceof DriverException ? $e->getMessage() : __('Unexpected error (see the application log).');
        $node = Node::query()->find($this->nodeId);

        if ($node !== null) {
            activity()->performedOn($node)->withProperties(['zone' => $this->zoneName, 'error' => $message])->log('driver zone removal failed');
        }
        Log::warning('Driver zone removal failed', ['node_id' => $this->nodeId, 'zone' => $this->zoneName, 'error' => $message]);
    }
}
