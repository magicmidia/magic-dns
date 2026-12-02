<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Onda 12 (docs/16 C5, C11, C13): isolation reason, heartbeat metrics/alerts, applied config and filter revisions,
 * last filter sync of external nodes, and the 5-minute health samples behind the 30-day availability.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('nodes', function (Blueprint $table): void {
            $table->string('isolation_reason', 255)->nullable();
            $table->timestampTz('isolated_at')->nullable();
            $table->char('isolated_by', 26)->nullable();
            // NodeMetrics / NodeAlert of the last heartbeat (docs/16 §2.2, P6).
            $table->jsonb('metrics')->nullable();
            $table->jsonb('alerts')->nullable();
            // 0 = the node manages its configuration locally (TOML only).
            $table->bigInteger('applied_config_revision')->default(0);
            $table->bigInteger('filter_revision')->nullable();
            $table->jsonb('filter_warnings')->nullable();
            // External nodes: last filter SyncResult {revision, synced_at, ok, message, warnings[]}.
            $table->jsonb('filter_sync')->nullable();
        });

        Schema::create('node_health_samples', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('node_id')->constrained('nodes')->cascadeOnDelete();
            $table->timestampTz('bucket');
            $table->boolean('online');
            $table->float('qps')->default(0);
            $table->integer('latency_p99_us')->nullable();
            $table->float('cpu_percent')->nullable();
            $table->bigInteger('rss_bytes')->nullable();
            $table->unique(['node_id', 'bucket'], 'idx_node_health_samples_node_bucket');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('node_health_samples');
        Schema::table('nodes', function (Blueprint $table): void {
            $table->dropColumn([
                'isolation_reason', 'isolated_at', 'isolated_by', 'metrics', 'alerts', 'applied_config_revision',
                'filter_revision', 'filter_warnings', 'filter_sync',
            ]);
        });
    }
};
