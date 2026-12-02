<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use DateTimeInterface;
use Illuminate\Contracts\Queue\ShouldBeUniqueUntilProcessing;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Log;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Support\DriverException;
use Modules\Filtering\Contracts\FilterBundles;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\NodeDriver;
use Throwable;

/**
 * New filter bundle revision → external managed node whose driver filters (docs/13 §2). Sends the latest bundle,
 * so a queued run covers any revision published before it starts. Serialized with every other driver write to the node.
 */
final class SyncFiltersToDriverJob implements ShouldBeUniqueUntilProcessing, ShouldQueue
{
    use Queueable;

    /** Attempts are unbounded until retryUntil() (a busy node releases the job, NodeDriver::writeLock); failures are not. */
    public int $tries = 0;

    public int $maxExceptions = 5;

    public function __construct(public readonly string $nodeId)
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

    public function uniqueId(): string
    {
        return $this->nodeId;
    }

    public function handle(NodeDriver $nodeDriver, FilterBundles $bundles): void
    {
        $node = Node::query()->find($this->nodeId);
        $current = $bundles->current();

        if ($node === null || $current === null) {
            return;
        }

        $warnings = [];
        try {
            $driver = $nodeDriver->for($node, write: true);
            if (! $driver instanceof FilteringDriverInterface || ! $driver->capabilities()->filtering()) {
                return;
            }

            $bundle = $current['bundle'];
            /** @var list<array<string, mixed>> $policies */
            $policies = $bundle['policies'] ?? [];
            $rewrites = array_values(array_unique(array_merge(...array_map(fn (array $p): array => (array) ($p['rewrites'] ?? []), $policies)), SORT_REGULAR));

            foreach ([
                fn () => $driver->syncBlocklists($current['blocklists']),
                fn () => $driver->syncFilterPolicies([
                    'default_block_mode' => (string) ($bundle['default_block_mode'] ?? 'zero_ip'),
                    'global_rules' => $bundle['global_rules'] ?? [],
                    'policies' => $policies,
                    // RPZ consumers (BIND9, Recursor): zone, key and the serial they should reach (docs/16 C8).
                    'revision' => $current['revision'],
                    'rpz_export' => $bundle['rpz_export'] ?? null,
                ]),
                fn () => $driver->syncCustomRewrites($rewrites),
            ] as $step) {
                $result = $step();
                if (! $result->ok) {
                    throw new DriverException($result->message, retryable: false);
                }
                // What the engine could not map (docs/13 §6): kept on the activity entry.
                $warnings = [...$warnings, ...($result->details['warnings'] ?? [])];
            }
        } catch (DriverException $e) {
            if (! $e->retryable) {
                $this->fail($e);

                return;
            }

            throw $e;
        }

        activity()->performedOn($node)->withProperties(['revision' => $current['revision'], ...($warnings === [] ? [] : ['warnings' => $warnings])])->log('filters synced to driver');
        // Last SyncResult shown on the node page and in the API (docs/16 C13).
        $node->forceFill(['filter_sync' => [
            'revision' => (int) $current['revision'], 'synced_at' => now()->toIso8601ZuluString(), 'ok' => true, 'message' => null,
            'warnings' => array_map('strval', $warnings),
        ]])->save();
    }

    public function failed(?Throwable $e): void
    {
        $message = $e instanceof DriverException ? $e->getMessage() : __('Unexpected error (see the application log).');
        $node = Node::query()->find($this->nodeId);

        if ($node !== null) {
            activity()->performedOn($node)->withProperties(['error' => $message])->log('driver filter sync failed');
            $node->forceFill(['filter_sync' => [
                'revision' => $node->filter_sync['revision'] ?? null, 'synced_at' => now()->toIso8601ZuluString(), 'ok' => false,
                'message' => $message, 'warnings' => [],
            ]])->save();
        }
        Log::warning('Driver filter sync failed', ['node_id' => $this->nodeId, 'error' => $message]);
    }
}
