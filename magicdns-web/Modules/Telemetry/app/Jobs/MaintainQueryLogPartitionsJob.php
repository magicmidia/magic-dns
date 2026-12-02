<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;
use Modules\Telemetry\Settings\TelemetrySettings;

/**
 * Daily (and after every migrate): creates the UTC day partitions `query_logs_YYYYMMDD` for today + 2 days and
 * drops the ones older than the retention (docs/11 §3). Rows that landed in `query_logs_default` for a day that
 * gets its partition are moved into it; default rows older than the retention are deleted. Idempotent.
 * MySQL/SQLite (docs/16 §8.2): plain table, rows past the retention are deleted. TimescaleDB store (docs/16 C9): the
 * hypertable's retention policy prunes it, so only the incident traces are handled here.
 */
final class MaintainQueryLogPartitionsJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $backoff = 60;

    public const int DAYS_AHEAD = 2;

    public function handle(TelemetrySettings $settings): void
    {
        $today = CarbonImmutable::now('UTC')->startOfDay();
        // A day partition holds [D, D+1): drop when D is more than `retention_days` before today.
        $cutoff = $today->subDays(max(1, $settings->retention_days));

        if (config('telemetry.query_log.store') === 'timescale') {
            // Nothing to do: the hypertable's retention policy prunes it.
        } elseif (! Dialect::isPgsql()) {
            DB::table('query_logs')->where('logged_at', '<', $cutoff->format('Y-m-d H:i:s'))->delete();
        } else {
            for ($i = 0; $i <= self::DAYS_AHEAD; $i++) {
                $this->ensurePartition($today->addDays($i));
            }
            foreach ($this->partitions() as $name => $day) {
                if ($day->lt($cutoff)) {
                    DB::statement(sprintf('DROP TABLE IF EXISTS %s', $name));
                }
            }
            DB::table('query_logs_default')->where('logged_at', '<', $cutoff->format('Y-m-d\TH:i:s\Z'))->delete();
        }

        // Incident trace snapshots hold client IPs and names too: they follow the same retention.
        DB::table('incidents')
            ->whereNotNull('trace_logs')
            ->where('created_at', '<', $cutoff)
            ->update(['trace_logs' => null]);
    }

    private function ensurePartition(CarbonImmutable $day): void
    {
        $name = 'query_logs_'.$day->format('Ymd');
        if (DB::scalar('SELECT to_regclass(?) IS NOT NULL', [$name])) {
            return;
        }

        [$from, $to] = [$day->format('Y-m-d').' 00:00:00+00', $day->addDay()->format('Y-m-d').' 00:00:00+00'];

        // Built standalone and attached, so rows already in the default partition for that day are moved, not lost.
        DB::transaction(function () use ($name, $from, $to): void {
            DB::statement('LOCK TABLE query_logs_default IN SHARE ROW EXCLUSIVE MODE');
            DB::statement(sprintf('CREATE TABLE %s (LIKE query_logs INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', $name));
            DB::statement(sprintf('INSERT INTO %s SELECT * FROM query_logs_default WHERE logged_at >= ? AND logged_at < ?', $name), [$from, $to]);
            DB::delete('DELETE FROM query_logs_default WHERE logged_at >= ? AND logged_at < ?', [$from, $to]);
            DB::statement(sprintf("ALTER TABLE query_logs ATTACH PARTITION %s FOR VALUES FROM ('%s') TO ('%s')", $name, $from, $to));
        });
    }

    /**
     * Day partitions of query_logs (the default partition excluded).
     *
     * @return array<string, CarbonImmutable>
     */
    private function partitions(): array
    {
        $names = DB::table('pg_inherits')
            ->join('pg_class as child', 'child.oid', '=', 'pg_inherits.inhrelid')
            ->join('pg_class as parent', 'parent.oid', '=', 'pg_inherits.inhparent')
            ->where('parent.relname', 'query_logs')
            ->pluck('child.relname');

        $out = [];
        foreach ($names as $name) {
            if (preg_match('/^query_logs_(\d{8})$/', (string) $name, $m) === 1) {
                $out[(string) $name] = CarbonImmutable::createFromFormat('Ymd', $m[1], 'UTC')->startOfDay();
            }
        }

        return $out;
    }
}
