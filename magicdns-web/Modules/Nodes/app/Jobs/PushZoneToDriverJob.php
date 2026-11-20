<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUniqueUntilProcessing;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Drivers\Support\DriverException;
use Modules\Nodes\Actions\PushZoneToDriverAction;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Throwable;

/**
 * Publish of a linked zone → external managed node (docs/13 §2). Unique per (node, zone) while queued: the run reads
 * the latest revision anyway. Final failure → link `failed` + last_error; the `driver_sync` detector opens the incident.
 */
final class PushZoneToDriverJob implements ShouldBeUniqueUntilProcessing, ShouldQueue
{
    use Queueable;

    public int $tries = 5;

    public function __construct(public readonly string $nodeId, public readonly string $zoneId, public readonly bool $force = false)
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

    public function uniqueId(): string
    {
        return $this->nodeId.':'.$this->zoneId;
    }

    public function handle(PushZoneToDriverAction $push): void
    {
        $node = Node::query()->find($this->nodeId);
        if ($node === null) {
            return;
        }

        try {
            $push->handle($node, $this->zoneId, $this->force);
        } catch (DriverException $e) {
            $this->link()?->update(['status' => SyncStatus::Syncing, 'retry_count' => $this->attempts(), 'last_error' => $e->getMessage()]);

            if (! $e->retryable) {
                $this->fail($e);

                return;
            }

            throw $e;
        }
    }

    public function failed(?Throwable $e): void
    {
        $this->link()?->update([
            'status' => SyncStatus::Failed,
            // Only DriverException messages are known to be free of secrets.
            'last_error' => $e instanceof DriverException ? $e->getMessage() : __('Unexpected error (see the application log).'),
        ]);
    }

    private function link(): ?NodeZoneSync
    {
        return NodeZoneSync::query()->where('node_id', $this->nodeId)->where('zone_id', $this->zoneId)->first();
    }
}
