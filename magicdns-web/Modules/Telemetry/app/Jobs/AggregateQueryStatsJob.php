<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Telemetry\Contracts\QueryLogRepository;

/**
 * Every 5 minutes (docs/16 C33): recomputes the previous and the current hour of `query_stats_hourly` (late gateway
 * batches land in the previous one) and drops buckets older than 90 days. Idempotent: an hour is replaced whole.
 */
final class AggregateQueryStatsJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public const int RETENTION_DAYS = 90;

    public int $tries = 3;

    public int $backoff = 60;

    public int $uniqueFor = 300;

    public function handle(QueryLogRepository $logs): void
    {
        $hour = CarbonImmutable::now('UTC')->startOfHour();
        foreach ([$hour->subHour(), $hour] as $from) {
            $this->aggregate($logs, $from);
        }
        DB::table('query_stats_hourly')->where('bucket', '<', $hour->subDays(self::RETENTION_DAYS))->delete();
    }

    public function aggregate(QueryLogRepository $logs, CarbonImmutable $from): void
    {
        $rows = array_map(fn (array $s): array => [
            'id' => strtolower((string) Str::ulid()),
            'bucket' => $from,
            ...$s,
            ...array_map(fn (array $v): string => json_encode((object) $v, JSON_THROW_ON_ERROR), [
                'by_rcode' => $s['by_rcode'], 'by_protocol' => $s['by_protocol'], 'by_qtype' => $s['by_qtype'],
                'top_names' => $s['top_names'], 'top_clients' => $s['top_clients'], 'top_blocked' => $s['top_blocked'],
            ]),
        ], $logs->hourlyStats($from, $from->addHour()));

        DB::transaction(function () use ($from, $rows): void {
            DB::table('query_stats_hourly')->where('bucket', $from)->delete();
            foreach (array_chunk($rows, 200) as $chunk) {
                DB::table('query_stats_hourly')->insert($chunk);
            }
        });
    }
}
