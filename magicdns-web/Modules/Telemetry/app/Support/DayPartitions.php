<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;

/**
 * Daily UTC partitions `<table>_YYYYMMDD` of a log table partitioned by `logged_at` with a `<table>_default`
 * partition (query_logs, system_logs). MySQL/SQLite keep plain tables: rows past the cutoff are deleted instead.
 */
final class DayPartitions
{
    public const int DAYS_AHEAD = 2;

    /**
     * Partitions for today + DAYS_AHEAD; drops day partitions older than $cutoff and default rows before it.
     */
    public static function maintain(string $table, CarbonImmutable $cutoff): void
    {
        if (! Dialect::isPgsql()) {
            DB::table($table)->where('logged_at', '<', $cutoff->format('Y-m-d H:i:s'))->delete();

            return;
        }

        $today = CarbonImmutable::now('UTC')->startOfDay();
        for ($i = 0; $i <= self::DAYS_AHEAD; $i++) {
            self::ensure($table, $today->addDays($i));
        }
        foreach (self::partitions($table) as $name => $day) {
            if ($day->lt($cutoff)) {
                DB::statement(sprintf('DROP TABLE IF EXISTS %s', $name));
            }
        }
        DB::table($table.'_default')->where('logged_at', '<', $cutoff->format('Y-m-d\TH:i:s\Z'))->delete();
    }

    private static function ensure(string $table, CarbonImmutable $day): void
    {
        $name = $table.'_'.$day->format('Ymd');
        if (DB::scalar('SELECT to_regclass(?) IS NOT NULL', [$name])) {
            return;
        }

        [$from, $to] = [$day->format('Y-m-d').' 00:00:00+00', $day->addDay()->format('Y-m-d').' 00:00:00+00'];

        // Built standalone and attached, so rows already in the default partition for that day are moved, not lost.
        DB::transaction(function () use ($table, $name, $from, $to): void {
            DB::statement(sprintf('LOCK TABLE %s_default IN SHARE ROW EXCLUSIVE MODE', $table));
            DB::statement(sprintf('CREATE TABLE %s (LIKE %s INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', $name, $table));
            DB::statement(sprintf('INSERT INTO %s SELECT * FROM %s_default WHERE logged_at >= ? AND logged_at < ?', $name, $table), [$from, $to]);
            DB::delete(sprintf('DELETE FROM %s_default WHERE logged_at >= ? AND logged_at < ?', $table), [$from, $to]);
            DB::statement(sprintf("ALTER TABLE %s ATTACH PARTITION %s FOR VALUES FROM ('%s') TO ('%s')", $table, $name, $from, $to));
        });
    }

    /**
     * Day partitions of $table (the default partition excluded).
     *
     * @return array<string, CarbonImmutable>
     */
    private static function partitions(string $table): array
    {
        $names = DB::table('pg_inherits')
            ->join('pg_class as child', 'child.oid', '=', 'pg_inherits.inhrelid')
            ->join('pg_class as parent', 'parent.oid', '=', 'pg_inherits.inhparent')
            ->where('parent.relname', $table)
            ->pluck('child.relname');

        $out = [];
        foreach ($names as $name) {
            if (preg_match('/^'.$table.'_(\d{8})$/', (string) $name, $m) === 1) {
                $out[(string) $name] = CarbonImmutable::createFromFormat('Ymd', $m[1], 'UTC')->startOfDay();
            }
        }

        return $out;
    }
}
