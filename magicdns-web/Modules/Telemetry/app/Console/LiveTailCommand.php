<?php

declare(strict_types=1);

namespace Modules\Telemetry\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Modules\Telemetry\Events\QueryLogsTailed;
use Pdo\Pgsql;
use Throwable;

/**
 * LISTEN magicdns_query_logs (one NOTIFY per gateway batch: {node_id, count, until}) and broadcast at most one
 * "new rows" signal per second (docs/11 §4); the pages fetch the rows themselves with their filters.
 */
final class LiveTailCommand extends Command
{
    protected $signature = 'telemetry:live {--once : Process one second of notifications and exit}';

    protected $description = 'Stream new query logs to the Web Live Tail (Reverb channel telemetry.query-logs)';

    public function handle(): int
    {
        $pdo = DB::connection()->getPdo();
        if (! $pdo instanceof Pgsql) {
            $this->error('telemetry:live needs the pgsql connection.');

            return self::FAILURE;
        }

        $pdo->exec('LISTEN magicdns_query_logs');
        $this->info('Listening on magicdns_query_logs…');
        $max = (int) config('telemetry.live.max_rows_per_second', 200);

        do {
            $deadline = microtime(true) + 1.0;
            /** @var array<string, array{count: int, until: string}> $batches newest notification per node wins */
            $batches = [];

            while (($left = (int) (($deadline - microtime(true)) * 1000)) > 0) {
                $note = $pdo->getNotify(\PDO::FETCH_ASSOC, $left);
                if ($note === false) {
                    break;
                }
                $payload = json_decode((string) ($note['payload'] ?? ''), true);
                if (! is_array($payload) || ! is_string($payload['node_id'] ?? null) || ! is_string($payload['until'] ?? null)) {
                    continue;
                }
                $node = $payload['node_id'];
                $batches[$node] = [
                    'count' => min($max, ($batches[$node]['count'] ?? 0) + max(0, (int) ($payload['count'] ?? 0))),
                    'until' => max($batches[$node]['until'] ?? '', $payload['until']),
                ];
            }

            if ($batches !== []) {
                $this->broadcast($batches);
            }
            usleep((int) max(0, ($deadline - microtime(true)) * 1_000_000));
        } while (! $this->option('once'));

        return self::SUCCESS;
    }

    /**
     * @param  array<string, array{count: int, until: string}>  $batches
     */
    private function broadcast(array $batches): void
    {
        try {
            broadcast(new QueryLogsTailed(
                array_sum(array_column($batches, 'count')),
                max(array_column($batches, 'until')),
            ));
        } catch (Throwable $e) {
            // Reverb down: the page falls back to polling; keep listening.
            Log::warning('live tail broadcast failed', ['error' => $e::class]);
        }
    }
}
