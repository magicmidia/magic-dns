<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * docs/16 §2.7 (contract with magic-dns-gateway, B12): `system_logs` (gateway COPY + pg_notify('magicdns_system_logs')
 * on PostgreSQL, batched INSERTs elsewhere; the Control Plane's own sources through SystemLogHandler). Never rename
 * columns. Also grants the gateway INSERT on `zone_transfers` (created earlier by the Zones module, C31).
 * Day partitions of system_logs: MaintainQueryLogPartitionsJob.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (Dialect::isPgsql()) {
            DB::statement(<<<'SQL'
                CREATE TABLE system_logs (
                    logged_at timestamptz NOT NULL,
                    source varchar(40) NOT NULL,
                    node_id char(26) NULL,
                    level varchar(8) NOT NULL,
                    target varchar(60) NOT NULL DEFAULT '',
                    message text NOT NULL,
                    fields jsonb NULL
                ) PARTITION BY RANGE (logged_at)
            SQL);
            DB::statement('CREATE TABLE system_logs_default PARTITION OF system_logs DEFAULT');
            DB::statement('CREATE INDEX system_logs_logged_at_idx ON system_logs (logged_at DESC)');
            DB::statement('CREATE INDEX system_logs_source_idx ON system_logs (source, node_id, logged_at)');
            DB::statement('CREATE INDEX system_logs_level_idx ON system_logs (level, logged_at)');
        } else {
            Schema::create('system_logs', function (Blueprint $table): void {
                $table->timestampTz('logged_at', 6);
                $table->string('source', 40);
                $table->char('node_id', 26)->nullable();
                $table->string('level', 8);
                $table->string('target', 60)->default('');
                $table->text('message');
                $table->json('fields')->nullable();
                $table->index('logged_at', 'system_logs_logged_at_idx');
                $table->index(['source', 'node_id', 'logged_at'], 'system_logs_source_idx');
                $table->index(['level', 'logged_at'], 'system_logs_level_idx');
            });
        }

        if (Dialect::isPgsql()) {
            Dialect::grantGatewayRead();
            // Same writer role as query_logs (docs/16 §2.7).
            DB::statement('GRANT INSERT ON system_logs TO magicdns_gateway_ro');
            // zone_transfers is created by the Zones module (docs/16 C31); the gateway writes its `xfr` rows too.
            if (Schema::hasTable('zone_transfers')) {
                DB::statement('GRANT INSERT ON zone_transfers TO magicdns_gateway_ro');
            }
        }
    }

    public function down(): void
    {
        Dialect::isPgsql() ? DB::statement('DROP TABLE IF EXISTS system_logs CASCADE') : Schema::dropIfExists('system_logs');
    }
};
