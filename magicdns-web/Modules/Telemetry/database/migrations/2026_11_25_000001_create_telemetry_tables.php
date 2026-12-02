<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Modules\Core\Support\Dialect;

/**
 * Contrato: docs/11_TELEMETRIA.md §3 (query_logs), §5 (incidentes, alert_rules) e §6 (notification_channels).
 * Daily partitions are created by MaintainQueryLogPartitionsJob (run after every migrate and daily).
 */
return new class extends Migration
{
    public function up(): void
    {
        if (Dialect::isPgsql()) {
            // Written by magic-dns-gateway with COPY (column list = docs/11 §1 + node_id). Never rename columns.
            DB::statement(<<<'SQL'
                CREATE TABLE query_logs (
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
                    flags smallint NOT NULL DEFAULT 0
                ) PARTITION BY RANGE (logged_at)
            SQL);
            DB::statement('CREATE TABLE query_logs_default PARTITION OF query_logs DEFAULT');
            // Declared on the parent: every partition gets them.
            DB::statement('CREATE INDEX query_logs_logged_at_idx ON query_logs (logged_at DESC)');
            DB::statement('CREATE INDEX query_logs_client_idx ON query_logs (client_ip, logged_at)');
            DB::statement('CREATE INDEX query_logs_qname_idx ON query_logs (qname text_pattern_ops)');
            DB::statement('CREATE INDEX query_logs_node_idx ON query_logs (node_id, logged_at)');

            Dialect::grantGatewayRead();
            // The gateway's only write (docs/03 §2.2). Inserts through the parent need no grant on partitions.
            DB::statement('GRANT INSERT ON query_logs TO magicdns_gateway_ro');
        } else {
            // MySQL/SQLite (docs/16 §8.2): plain table, pruned by date; same columns, written by the gateway.
            Schema::create('query_logs', function (Blueprint $table): void {
                $table->timestampTz('logged_at', 6);
                $table->char('node_id', 26);
                $table->string('client_ip', 45)->nullable();
                $table->string('qname', 255);
                $table->string('qtype', 16);
                $table->string('rcode', 16);
                $table->string('protocol', 10);
                $table->string('source', 20);
                $table->integer('latency_us');
                $table->string('matched_rule', 255)->nullable();
                $table->smallInteger('flags')->default(0);
                $table->index('logged_at', 'query_logs_logged_at_idx');
                $table->index(['client_ip', 'logged_at'], 'query_logs_client_idx');
                $table->index('qname', 'query_logs_qname_idx');
                $table->index(['node_id', 'logged_at'], 'query_logs_node_idx');
            });
        }

        Schema::create('incidents', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('node_id')->nullable()->constrained('nodes')->nullOnDelete();
            $table->foreignUlid('zone_id')->nullable()->constrained('zones')->nullOnDelete();
            $table->string('severity', 10);
            $table->string('category', 40);
            $table->string('title', 255);
            $table->text('details')->nullable();
            $table->text('trace_logs')->nullable();
            $table->string('status', 20)->default('open');
            $table->string('fingerprint', 191);
            $table->integer('occurrences')->default(1);
            $table->foreignUlid('ack_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestampTz('ack_at')->nullable();
            $table->timestampTz('resolved_at')->nullable();
            $table->timestampTz('last_seen_at')->useCurrent();
            $table->timestampsTz();
            $table->index(['status', 'severity', 'created_at'], 'idx_incidents_status_severity');
        });
        // Dedup: at most one open/acknowledged incident per fingerprint. MySQL has no partial index: a generated
        // column that is NULL once the incident is resolved carries the unique index instead.
        if (Dialect::driver() === 'mysql') {
            DB::statement("ALTER TABLE incidents ADD active_fingerprint varchar(191) GENERATED ALWAYS AS (IF(status IN ('open', 'acknowledged'), fingerprint, NULL)) STORED");
            DB::statement('CREATE UNIQUE INDEX incidents_active_fingerprint_unique ON incidents (active_fingerprint)');
        } else {
            DB::statement("CREATE UNIQUE INDEX incidents_active_fingerprint_unique ON incidents (fingerprint) WHERE status IN ('open', 'acknowledged')");
        }

        Schema::create('incident_events', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('incident_id')->constrained('incidents')->cascadeOnDelete();
            // opened | escalated | notified | notify_failed | acked | resolved | auto_resolved | comment | action
            $table->string('type', 20);
            $table->foreignUlid('user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->text('message')->nullable();
            $table->timestampTz('created_at')->useCurrent();
            $table->index(['incident_id', 'created_at']);
        });

        Schema::create('alert_rules', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('category', 40)->unique();
            $table->string('severity', 10);
            $table->boolean('enabled')->default(true);
            $table->jsonb('thresholds')->default(Dialect::jsonDefault('{}'));
            $table->timestampsTz();
        });

        // Defaults of docs/11 §5. escalate_after_minutes: open (not acked) this long → one severity up.
        $defaults = [
            'heartbeat_lost' => ['crit', ['seconds' => 60]],
            'sync_failed' => ['warn', ['lag_seconds' => 300, 'escalate_after_minutes' => 30]],
            'anomaly_nxdomain' => ['warn', ['min_nxdomain' => 100, 'min_ratio' => 0.5, 'window_minutes' => 5, 'resolve_after_minutes' => 15, 'escalate_after_minutes' => 30]],
            'anomaly_tunneling' => ['warn', ['min_queries' => 20, 'window_minutes' => 5, 'resolve_after_minutes' => 15, 'escalate_after_minutes' => 30]],
            'anomaly_burst' => ['info', ['min_queries' => 3000, 'window_minutes' => 1, 'resolve_after_minutes' => 15, 'escalate_after_minutes' => 30]],
            'blocklist_failed' => ['warn', ['escalate_after_minutes' => 1440]],
        ];
        foreach ($defaults as $category => [$severity, $thresholds]) {
            DB::table('alert_rules')->insert([
                'id' => strtolower((string) Str::ulid()), 'category' => $category, 'severity' => $severity, 'enabled' => true,
                'thresholds' => json_encode($thresholds, JSON_THROW_ON_ERROR), 'created_at' => now(), 'updated_at' => now(),
            ]);
        }

        Schema::create('notification_channels', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120);
            $table->string('type', 20);
            $table->text('config');
            $table->string('min_severity', 10)->default('warn');
            $table->boolean('enabled')->default(true);
            $table->timestampsTz();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('notification_channels');
        Schema::dropIfExists('alert_rules');
        Schema::dropIfExists('incident_events');
        Schema::dropIfExists('incidents');
        Dialect::isPgsql() ? DB::statement('DROP TABLE IF EXISTS query_logs CASCADE') : Schema::dropIfExists('query_logs');
    }
};
