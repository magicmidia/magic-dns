<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Backup;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;
use RuntimeException;

/**
 * Portable data dump of the instance (docs/16 C25): one JSON-lines file per table, the same on the three databases,
 * no pg_dump/mysqldump binaries. The schema comes from the migrations, so a restore needs the same or a newer
 * version and the same database driver. Logs, metrics, queues and caches are not backed up.
 */
final class DatabaseDump
{
    /** @var list<string> Data never backed up (partitions `<table>_YYYYMMDD` / `<table>_default` included). */
    public const array SKIPPED = [
        'migrations', 'cache', 'cache_locks', 'sessions', 'jobs', 'job_batches', 'failed_jobs', 'password_reset_tokens',
        'query_logs', 'system_logs', 'query_stats_hourly', 'node_health_samples', 'node_command_outbox', 'zone_transfers',
        'backup_runs', 'audit_prune',
    ];

    /** @var list<string> DNSSEC private keys and TSIG secrets (switch "include keys"). */
    public const array KEY_TABLES = ['dnssec_keys', 'tsig_keys'];

    private const int CHUNK = 500;

    /**
     * Writes `<dir>/<table>.jsonl` for every backed-up table inside one consistent read.
     *
     * @return array<string, int> rows per table
     */
    public static function dump(string $dir, bool $includeKeys): array
    {
        $excluded = $includeKeys ? [] : self::KEY_TABLES;
        $tables = array_values(array_diff(self::tables(), $excluded));
        $write = function () use ($dir, $tables, $excluded): array {
            $counts = [];
            foreach ($tables as $table) {
                $counts[$table] = self::dumpTable($dir, $table, $excluded);
            }

            return $counts;
        };

        if (DB::transactionLevel() > 0) {
            return $write();
        }

        return DB::transaction(function () use ($write): array {
            if (Dialect::isPgsql()) {
                DB::statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
            }

            return $write();
        });
    }

    /**
     * Replaces the data of the dumped tables (and of the tables that reference them) with the dump, in one transaction.
     *
     * @param  list<string>  $tables  tables present in the dump
     * @return array<string, int> rows restored per table
     */
    public static function restore(string $dir, array $tables): array
    {
        $current = Schema::getTableListing(schemaQualified: false);
        $restored = array_values(array_intersect($tables, $current));
        $foreign = [];
        foreach ($current as $table) {
            foreach (Schema::getForeignKeys($table) as $fk) {
                $foreign[$table][] = ['columns' => $fk['columns'], 'table' => $fk['foreign_table']];
            }
        }

        // Rows referencing restored tables go too (e.g. health samples of the nodes being replaced).
        $wiped = $restored;
        do {
            $added = false;
            foreach ($foreign as $table => $fks) {
                if (! in_array($table, $wiped, true) && array_intersect(array_column($fks, 'table'), $wiped) !== []) {
                    $wiped[] = $table;
                    $added = true;
                }
            }
        } while ($added);
        $order = self::parentsFirst($wiped, $foreign);

        $counts = DB::transaction(function () use ($dir, $order, $restored, $foreign): array {
            self::auditPrune(true);
            foreach (array_reverse($order) as $table) {
                DB::table($table)->delete();
            }
            $counts = [];
            foreach (array_values(array_intersect($order, $restored)) as $table) {
                $self = [];
                foreach ($foreign[$table] ?? [] as $fk) {
                    if ($fk['table'] === $table) {
                        $self = [...$self, ...$fk['columns']];
                    }
                }
                $counts[$table] = self::restoreTable($dir, $table, $self);
            }
            self::auditPrune(false);

            return $counts;
        });

        if (Dialect::isPgsql()) {
            foreach ($restored as $table) {
                foreach (Schema::getColumns($table) as $column) {
                    if ($column['auto_increment']) {
                        DB::select('SELECT setval(pg_get_serial_sequence(?, ?), GREATEST(COALESCE((SELECT MAX('.DB::getQueryGrammar()->wrap($column['name']).') FROM '.DB::getQueryGrammar()->wrapTable($table).'), 0), 1))', [$table, $column['name']]);
                    }
                }
            }
        }

        return $counts;
    }

    /**
     * @return list<string>
     */
    public static function tables(): array
    {
        $partition = '/^('.implode('|', array_map('preg_quote', self::SKIPPED)).')_(\d{8}|default)$/';

        return array_values(array_filter(
            Schema::getTableListing(schemaQualified: false),
            fn (string $t): bool => ! in_array($t, self::SKIPPED, true) && preg_match($partition, $t) !== 1,
        ));
    }

    /**
     * @param  list<string>  $excluded
     */
    private static function dumpTable(string $dir, string $table, array $excluded): int
    {
        $columns = collect(Schema::getColumns($table))->keyBy('name');
        // FKs to a table left out of the backup: nullable ones become NULL, rows that need them are dropped.
        $orphans = [];
        foreach (Schema::getForeignKeys($table) as $fk) {
            if (in_array($fk['foreign_table'], $excluded, true)) {
                $orphans = [...$orphans, ...$fk['columns']];
            }
        }
        $primary = collect(Schema::getIndexes($table))->firstWhere('primary', true)['columns'] ?? [];
        $order = $columns->has('chain_seq') ? ['chain_seq'] : $primary;

        $file = fopen($dir.'/'.$table.'.jsonl', 'wb');
        if ($file === false) {
            throw new RuntimeException("Cannot write {$table}.jsonl");
        }
        $count = 0;
        $query = DB::table($table);
        foreach ($order as $column) {
            $query->orderBy($column);
        }
        $rows = $order === [] ? $query->cursor() : $query->lazy(1000);
        foreach ($rows as $row) {
            $row = (array) $row;
            foreach ($orphans as $column) {
                if ($row[$column] !== null && ! ($columns[$column]['nullable'] ?? false)) {
                    continue 2;
                }
                $row[$column] = null;
            }
            fwrite($file, json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n");
            $count++;
        }
        fclose($file);

        return $count;
    }

    /**
     * @param  list<string>  $selfColumns  self-references (records.ptr_for_record_id), set after every row exists
     */
    private static function restoreTable(string $dir, string $table, array $selfColumns): int
    {
        $path = $dir.'/'.$table.'.jsonl';
        if (! is_file($path)) {
            return 0;
        }
        $columns = collect(Schema::getColumns($table))->reject(fn (array $c): bool => ($c['generation'] ?? null) !== null)->pluck('name')->all();
        $allowed = array_flip($columns);
        $file = fopen($path, 'rb');
        if ($file === false) {
            throw new RuntimeException("Cannot read {$table}.jsonl");
        }
        $count = 0;
        $chunk = [];
        $links = [];
        while (($line = fgets($file)) !== false) {
            if (trim($line) === '') {
                continue;
            }
            // Columns dropped since the backup are ignored; new ones take their defaults.
            $row = array_intersect_key((array) json_decode($line, true, flags: JSON_THROW_ON_ERROR), $allowed);
            foreach ($selfColumns as $column) {
                if (($row[$column] ?? null) !== null) {
                    $links[] = [$row['id'], $column, $row[$column]];
                    $row[$column] = null;
                }
            }
            $chunk[] = $row;
            if (count($chunk) === self::CHUNK) {
                DB::table($table)->insert($chunk);
                $count += count($chunk);
                $chunk = [];
            }
        }
        fclose($file);
        if ($chunk !== []) {
            DB::table($table)->insert($chunk);
            $count += count($chunk);
        }
        foreach ($links as [$id, $column, $value]) {
            DB::table($table)->where('id', $id)->update([$column => $value]);
        }

        return $count;
    }

    /**
     * @param  list<string>  $tables
     * @param  array<string, list<array{columns: list<string>, table: string}>>  $foreign
     * @return list<string>
     */
    private static function parentsFirst(array $tables, array $foreign): array
    {
        $order = [];
        $pending = $tables;
        while ($pending !== []) {
            $progress = false;
            foreach ($pending as $i => $table) {
                $parents = array_diff(array_intersect(array_column($foreign[$table] ?? [], 'table'), $tables), [$table], $order);
                if ($parents === []) {
                    $order[] = $table;
                    unset($pending[$i]);
                    $progress = true;
                }
            }
            if (! $progress) {
                throw new RuntimeException('Foreign key cycle between: '.implode(', ', $pending));
            }
        }

        return $order;
    }

    /**
     * The immutable audit only lets rows go with the dialect's prune flag (docs/16 C12, AuditChain::prune).
     */
    private static function auditPrune(bool $on): void
    {
        if (! Schema::hasTable('activity_log')) {
            return;
        }
        match (Dialect::driver()) {
            'pgsql' => DB::statement($on ? "SET LOCAL magicdns.audit_prune = 'on'" : "SET LOCAL magicdns.audit_prune = 'off'"),
            'mysql' => DB::statement($on ? "SET @magicdns_audit_prune = 'on'" : 'SET @magicdns_audit_prune = NULL'),
            default => Schema::hasTable('audit_prune') ? ($on ? DB::table('audit_prune')->insert(['on' => true]) : DB::table('audit_prune')->delete()) : null,
        };
    }
}
