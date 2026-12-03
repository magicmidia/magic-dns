<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Modules\Core\Models\Activity;
use Modules\Core\Settings\LogSettings;

/**
 * Hash chain and retention of the immutable audit (docs/16 C12, docs/12 §8). PostgreSQL chains in a BEFORE INSERT
 * trigger; MySQL/SQLite chain here, from Activity::creating. Both use the same canonical line.
 */
final class AuditChain
{
    public const string STATUS_CACHE = 'audit:chain-status';

    /** @var list<string> */
    private const array COLUMNS = ['id', 'log_name', 'description', 'subject_type', 'subject_id', 'event', 'causer_type',
        'causer_id', 'attribute_changes', 'properties', 'created_at'];

    /** @var list<string> */
    private const array JSON_COLUMNS = ['attribute_changes', 'properties'];

    /**
     * sha256(prev || 0x1F || fields joined by 0x1F), NULL = ''. On MySQL/SQLite JSON columns are canonicalized (MySQL
     * rewrites JSON text on storage); PostgreSQL `json` keeps the text verbatim, as its trigger hashed it.
     *
     * @param  array<string, mixed>  $row
     */
    public static function hash(?string $prev, array $row): string
    {
        $canonicalJson = ! Dialect::isPgsql();
        $fields = array_map(function (string $column) use ($row, $canonicalJson): string {
            $value = $row[$column] ?? null;
            if ($value !== null && $canonicalJson && in_array($column, self::JSON_COLUMNS, true)) {
                return self::canonicalJson(json_decode((string) $value, true));
            }

            return (string) $value;
        }, self::COLUMNS);

        return hash('sha256', ($prev ?? '')."\x1f".implode("\x1f", $fields));
    }

    /**
     * MySQL/SQLite: chain the row being created (PostgreSQL does it in its trigger).
     */
    public static function chain(Activity $activity): void
    {
        if (Dialect::isPgsql() || ! app(LogSettings::class)->audit_hash_chain) {
            return;
        }

        if ($activity->getKey() === null) {
            $activity->setUniqueIds();
        }
        if ($activity->usesTimestamps()) {
            $activity->updateTimestamps();
        }

        // shortcut: SQLite reads the head without a lock (single-writer installs); two writers racing would hit the
        // chain_seq unique index. MySQL serializes with a named lock released after the insert (Activity::created).
        if (Dialect::driver() === 'mysql') {
            DB::selectOne("SELECT GET_LOCK('magicdns_audit_chain', 10)");
        }
        $last = DB::table('activity_log')->whereNotNull('chain_seq')->orderByDesc('chain_seq')->first(['chain_seq', 'hash']);

        $activity->setAttribute('chain_seq', ((int) ($last->chain_seq ?? 0)) + 1);
        $activity->setAttribute('prev_hash', $last->hash ?? null);
        $activity->setAttribute('hash', self::hash($last->hash ?? null, $activity->getAttributes()));
    }

    public static function released(): void
    {
        if (Dialect::driver() === 'mysql') {
            DB::selectOne("SELECT RELEASE_LOCK('magicdns_audit_chain')");
        }
    }

    /**
     * Walks the chain in order: each row must follow the previous one (seq + 1, prev_hash) and recompute to its hash.
     * The first remaining row anchors the walk (older rows may have been pruned by retention).
     *
     * @return list<array{id: string, chain_seq: int, problem: string}>
     */
    public static function verify(): array
    {
        $broken = [];
        $previous = null;

        DB::table('activity_log')->whereNotNull('chain_seq')
            ->lazyById(1000, 'chain_seq')
            ->each(function (object $row) use (&$broken, &$previous): void {
                $seq = (int) $row->chain_seq;
                $problem = match (true) {
                    $previous !== null && $seq !== $previous['seq'] + 1 => 'gap',
                    $previous !== null && $row->prev_hash !== $previous['hash'] => 'prev_hash',
                    self::hash($row->prev_hash, (array) $row) !== $row->hash => 'hash',
                    default => null,
                };
                if ($problem !== null) {
                    $broken[] = ['id' => (string) $row->id, 'chain_seq' => $seq, 'problem' => $problem];
                }
                $previous = ['seq' => $seq, 'hash' => (string) $row->hash];
            });

        return $broken;
    }

    /**
     * "Cadeia íntegra" badge of the Audit tab (M-ACESSOS): last verification result, recomputed at most hourly (the
     * walk reads the whole table); `magicdns:audit:verify` refreshes it.
     *
     * @return array{ok: bool, broken: int, checked_at: string}
     */
    public static function status(): array
    {
        /** @var array{ok: bool, broken: int, checked_at: string} */
        return Cache::remember(self::STATUS_CACHE, now()->addHour(), fn (): array => self::remember(self::verify()));
    }

    /**
     * @param  list<array{id: string, chain_seq: int, problem: string}>  $broken
     * @return array{ok: bool, broken: int, checked_at: string}
     */
    public static function remember(array $broken): array
    {
        $status = ['ok' => $broken === [], 'broken' => count($broken), 'checked_at' => now()->toIso8601String()];
        Cache::put(self::STATUS_CACHE, $status, now()->addHour());

        return $status;
    }

    /**
     * Deletes rows older than LogSettings.audit_retention_days with the dialect's prune flag raised for this
     * transaction only. Returns the number of rows removed.
     */
    public static function prune(): int
    {
        $cutoff = now()->subDays(app(LogSettings::class)->audit_retention_days);

        return DB::transaction(function () use ($cutoff): int {
            match (Dialect::driver()) {
                'pgsql' => DB::statement("SET LOCAL magicdns.audit_prune = 'on'"),
                'mysql' => DB::statement("SET @magicdns_audit_prune = 'on'"),
                default => DB::table('audit_prune')->insert(['on' => true]),
            };

            try {
                return DB::table('activity_log')->where('created_at', '<', $cutoff)->delete();
            } finally {
                // Also reset on PostgreSQL: SET LOCAL would outlive a call nested in an outer transaction.
                match (Dialect::driver()) {
                    'pgsql' => DB::statement("SET LOCAL magicdns.audit_prune = 'off'"),
                    'mysql' => DB::statement('SET @magicdns_audit_prune = NULL'),
                    default => DB::table('audit_prune')->delete(),
                };
            }
        });
    }

    private static function canonicalJson(mixed $value): string
    {
        $sort = function (mixed $v) use (&$sort): mixed {
            if (is_array($v)) {
                if (! array_is_list($v)) {
                    ksort($v, SORT_STRING);
                }

                return array_map($sort, $v);
            }

            return $v;
        };

        return json_encode($sort($value), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
    }
}
