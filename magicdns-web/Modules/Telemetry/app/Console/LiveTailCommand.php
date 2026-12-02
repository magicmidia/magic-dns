<?php

declare(strict_types=1);

namespace Modules\Telemetry\Console;

use Carbon\CarbonImmutable;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Events\OverviewTicked;
use Modules\Telemetry\Events\QueryLogsTailed;
use Pdo\Pgsql;
use Throwable;

/**
 * LISTEN magicdns_query_logs (one NOTIFY per gateway batch: {node_id, count, until}) and broadcast at most one
 * "new rows" signal per second (docs/11 §4); the pages fetch the rows themselves with their filters. MySQL/SQLite
 * poll the table instead (docs/16 §8.2).
 */
final class LiveTailCommand extends Command
{
    protected $signature = 'telemetry:live {--once : Process one second of notifications and exit}';

    protected $description = 'Stream new query logs to the Web Live Tail (Reverb channel telemetry.query-logs)';

    public function handle(): int
    {
        $pdo = DB::connection()->getPdo();
        if (! $pdo instanceof Pgsql) {
            return $this->poll();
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
     * MySQL/SQLite (docs/16 §8.2): no LISTEN/NOTIFY, so new rows are counted once per second instead.
     */
    private function poll(): int
    {
        $this->info('Polling query_logs every second (no LISTEN/NOTIFY on this database)…');
        $max = (int) config('telemetry.live.max_rows_per_second', 200);
        $since = (string) (DB::table('query_logs')->max('logged_at') ?? now('UTC')->format('Y-m-d H:i:s.u'));

        do {
            $deadline = microtime(true) + 1.0;
            $batches = [];
            foreach (DB::table('query_logs')->where('logged_at', '>', $since)->groupBy('node_id')
                ->get(['node_id', DB::raw('count(*) AS count'), DB::raw('max(logged_at) AS until')]) as $row) {
                $until = (string) $row->until;
                $batches[trim((string) $row->node_id)] = ['count' => min($max, (int) $row->count), 'until' => CarbonImmutable::parse($until, 'UTC')->toIso8601ZuluString('microsecond')];
                $since = max($since, $until);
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
            $this->tickOverview(array_keys($batches));
        } catch (Throwable $e) {
            // Reverb down: the page falls back to polling; keep listening.
            Log::warning('live tail broadcast failed', ['error' => $e::class]);
        }
    }

    /**
     * Live Overview (docs/16 C17): one tick on `overview.all` and one per cluster that got rows, from the last
     * 10 s of logs. Runs inside the 1 s loop, so each channel gets at most one tick per second.
     *
     * @param  list<string>  $activeNodes
     */
    private function tickOverview(array $activeNodes): void
    {
        $logs = app(QueryLogRepository::class);
        $now = now();
        // shortcut: reads Nodes' table directly (no Nodes read contract yet), like the Overview page.
        $nodes = DB::table('nodes')->get(['id', 'cluster_id', 'status']);
        $clusters = $nodes->whereIn('id', $activeNodes)->pluck('cluster_id')->filter()->unique()->values()->all();

        foreach ([null, ...$clusters] as $cluster) {
            $members = $cluster === null ? $nodes : $nodes->where('cluster_id', $cluster);
            $totals = $logs->totals($now->copy()->subSeconds(10), $cluster === null ? null : $members->pluck('id')->map(fn ($id): string => (string) $id)->values()->all());
            $recursive = $totals['cache'] + $totals['upstream'];
            broadcast(new OverviewTicked(
                $cluster === null ? 'all' : (string) $cluster,
                $now->getTimestamp(),
                round($totals['total'] / 10, 1),
                $recursive > 0 ? round(100 * $totals['cache'] / $recursive, 1) : null,
                $totals['total'] > 0 ? round(100 * $totals['blocked'] / $totals['total'], 1) : null,
                $totals['errors'],
                ['online' => $members->where('status', 'online')->count(), 'total' => $members->count()],
            ));
        }
    }
}
