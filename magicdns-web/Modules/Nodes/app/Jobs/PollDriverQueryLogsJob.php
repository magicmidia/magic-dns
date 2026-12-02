<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Queue\Middleware\WithoutOverlapping;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Support\DriverException;
use Modules\Filtering\Contracts\FilterBundles;
use Modules\Filtering\Support\ClientLogMode;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Degraded;
use Modules\Nodes\States\Online;
use Modules\Nodes\Support\NodeDriver;
use Modules\Telemetry\Contracts\QueryLogRepository;

/**
 * Query logs of external engines with capability `query_logs` (AdGuard, Pi-hole; docs/16 C15), scheduled every
 * minute: without a node id it fans out one job per online node. Reads from `nodes.query_log_cursor`, at most
 * MAX_ROWS per run, applies the client policy's `log_mode` and writes through the Telemetry repository.
 */
final class PollDriverQueryLogsJob implements ShouldQueue
{
    use Queueable;

    /** Rows per node per minute (docs/16 C15). */
    public const int MAX_ROWS = 5000;

    public int $tries = 1;

    public function __construct(public readonly ?string $nodeId = null) {}

    /**
     * @return list<object>
     */
    public function middleware(): array
    {
        return $this->nodeId === null ? [] : [(new WithoutOverlapping('query-logs:'.$this->nodeId))->dontRelease()->expireAfter(120)];
    }

    public function handle(NodeDriver $nodeDriver, FilterBundles $bundles, QueryLogRepository $logs): void
    {
        if ($this->nodeId === null) {
            Node::query()->external()->whereState('status', [Online::class, Degraded::class])
                ->pluck('id')->each(fn (string $id) => self::dispatch($id));

            return;
        }

        $node = Node::query()->find($this->nodeId);
        if ($node === null || ! $node->isExternal()) {
            return;
        }
        $driver = $nodeDriver->for($node);
        if (! $driver instanceof FilteringDriverInterface || ! $driver->capabilities()->query_logs) {
            return;
        }

        try {
            $page = $driver->fetchQueryLogs($node->query_log_cursor, self::MAX_ROWS);
        } catch (DriverException) {
            return; // the health poll reports the node; the cursor stays, so the next run catches up
        }

        /** @var list<array<string, mixed>> $policies */
        $policies = $bundles->current()['bundle']['policies'] ?? [];
        $rows = array_map(fn (array $row): array => [
            ...$row,
            'node_id' => $node->id,
            'client_ip' => ClientLogMode::apply($policies, $row['client_ip']),
            'flags' => 0,
        ], array_slice($page->rows, -self::MAX_ROWS));

        $logs->ingest($rows);
        $node->forceFill(['query_log_cursor' => $page->cursor])->save();
    }
}
