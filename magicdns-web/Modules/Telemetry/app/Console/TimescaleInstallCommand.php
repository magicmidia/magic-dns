<?php

declare(strict_types=1);

namespace Modules\Telemetry\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Repositories\TimescaleQueryLogRepository;
use Modules\Telemetry\Settings\TelemetrySettings;
use Throwable;

/**
 * Prepares the TimescaleDB query log store (docs/16 C9): extension, `query_logs` hypertable (same columns as the
 * Control Plane table, 1-day chunks), retention = TelemetrySettings.retention_days, compression after 2 days.
 * Idempotent: run again after changing the retention.
 */
final class TimescaleInstallCommand extends Command
{
    protected $signature = 'magicdns:timescale:install';

    protected $description = 'Create the TimescaleDB hypertable for query logs (MAGICDNS_QUERY_LOG_STORE=timescale)';

    public function handle(TelemetrySettings $settings): int
    {
        $db = DB::connection(TimescaleQueryLogRepository::CONNECTION);

        try {
            $db->statement('CREATE EXTENSION IF NOT EXISTS timescaledb');
        } catch (Throwable $e) {
            $this->error('TimescaleDB is not reachable or the extension is missing: '.$e->getMessage());

            return self::FAILURE;
        }

        // Written by magic-dns-gateway with COPY (column list = docs/11 §1 + node_id + docs/16 §2.7). Never rename columns.
        $db->statement(<<<'SQL'
            CREATE TABLE IF NOT EXISTS query_logs (
                logged_at timestamptz NOT NULL,
                node_id char(26) NOT NULL,
                client_ip inet NULL,
                qname varchar(255) NOT NULL,
                qtype varchar(16) NOT NULL,
                rcode varchar(16) NOT NULL,
                protocol varchar(10) NOT NULL,
                source varchar(20) NOT NULL,
                latency_us integer NOT NULL,
                matched_rule varchar(255) NULL,
                flags smallint NOT NULL DEFAULT 0,
                answers text[] NULL,
                ede_code smallint NULL
            )
        SQL);
        $db->statement("SELECT create_hypertable('query_logs', by_range('logged_at', INTERVAL '1 day'), if_not_exists => TRUE)");
        $db->statement('CREATE INDEX IF NOT EXISTS query_logs_client_idx ON query_logs (client_ip, logged_at DESC)');
        $db->statement('CREATE INDEX IF NOT EXISTS query_logs_qname_idx ON query_logs (qname text_pattern_ops)');
        $db->statement('CREATE INDEX IF NOT EXISTS query_logs_node_idx ON query_logs (node_id, logged_at DESC)');

        $db->statement("ALTER TABLE query_logs SET (timescaledb.compress, timescaledb.compress_segmentby = 'node_id', timescaledb.compress_orderby = 'logged_at DESC')");
        $compressAfter = (int) config('telemetry.query_log.timescale_compress_after_days', 2);
        $db->statement("SELECT add_compression_policy('query_logs', make_interval(days => ?), if_not_exists => TRUE)", [$compressAfter]);

        // Replaced, not kept: the retention may have changed since the last run.
        $db->statement("SELECT remove_retention_policy('query_logs', if_exists => TRUE)");
        $db->statement("SELECT add_retention_policy('query_logs', make_interval(days => ?))", [max(1, $settings->retention_days)]);

        $this->info("query_logs hypertable ready (retention {$settings->retention_days} d, compression after {$compressAfter} d).");

        return self::SUCCESS;
    }
}
