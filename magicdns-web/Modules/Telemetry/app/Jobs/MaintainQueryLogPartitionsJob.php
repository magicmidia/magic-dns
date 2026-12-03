<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Settings\LogSettings;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\DayPartitions;

/**
 * Daily (and after every migrate): creates the UTC day partitions `query_logs_YYYYMMDD` / `system_logs_YYYYMMDD`
 * for today + 2 days and drops the ones older than their retention (docs/11 §3, docs/16 C24). Rows that landed in
 * the default partition for a day that gets its partition are moved into it. Idempotent. MySQL/SQLite (docs/16
 * §8.2): plain tables, rows past the retention are deleted. TimescaleDB store (docs/16 C9): the hypertable's
 * retention policy prunes query_logs, so only the incident traces and system_logs are handled here.
 */
final class MaintainQueryLogPartitionsJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $backoff = 60;

    public function handle(TelemetrySettings $settings, LogSettings $logs): void
    {
        $today = CarbonImmutable::now('UTC')->startOfDay();
        // A day partition holds [D, D+1): drop when D is more than `retention_days` before today.
        $cutoff = $today->subDays(max(1, $settings->retention_days));

        if (config('telemetry.query_log.store') !== 'timescale') {
            DayPartitions::maintain('query_logs', $cutoff);
        }
        if (Schema::hasTable('system_logs')) {
            DayPartitions::maintain('system_logs', $today->subDays(max(1, $logs->system_retention_days)));
        }

        // Incident trace snapshots hold client IPs and names too: they follow the same retention.
        DB::table('incidents')
            ->whereNotNull('trace_logs')
            ->where('created_at', '<', $cutoff)
            ->update(['trace_logs' => null]);
    }
}
