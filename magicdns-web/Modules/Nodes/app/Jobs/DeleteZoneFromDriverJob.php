<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use DateTimeInterface;
use Illuminate\Contracts\Queue\ShouldQueueAfterCommit;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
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
 * Queued after commit (the zone row must be gone) and skipped when the node is linked again to a zone of that name
 * (re-linked or re-created meanwhile), so a delayed retry never removes a live zone. Serialized per node.
 */
final class DeleteZoneFromDriverJob implements ShouldQueueAfterCommit
{
    use Queueable;

    /** Attempts are unbounded until retryUntil() (a busy node releases the job, NodeDriver::writeLock); failures are not. */
    public int $tries = 0;

    public int $maxExceptions = 5;

    public function __construct(public readonly string $nodeId, public readonly string $zoneName, public readonly string $zoneType)
    {
        $this->onQueue('sync-high-priority');
    }

    /**
     * Waits between the 5 tries (docs/13 §2).
     *
     * @return list<int>
     */
    public function backoff(): array
    {
        return [10, 30, 60, 120];
    }

    public function retryUntil(): DateTimeInterface
    {
        return now()->addHours(2);
    }

    /**
     * @return list<object>
     */
    public function middleware(): array
    {
        return [NodeDriver::writeLock($this->nodeId)];
    }

    public function handle(NodeDriver $nodeDriver): void
    {
        $node = Node::query()->find($this->nodeId);
        if ($node === null || $this->relinked()) {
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

    /**
     * shortcut: joins Zones' table directly for the name (no Zones read contract yet), like the Topology page.
     */
    private function relinked(): bool
    {
        return DB::table('node_zone_sync')
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->where('node_zone_sync.node_id', $this->nodeId)
            ->where('zones.name', rtrim(strtolower($this->zoneName), '.').'.')
            ->exists();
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
