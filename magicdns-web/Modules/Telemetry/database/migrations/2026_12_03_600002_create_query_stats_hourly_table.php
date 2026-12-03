<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Hourly per-node rollup of query_logs (docs/16 C33): the Dashboard's 24 h / 7 d / 30 d never scan query_logs.
 * Filled every 5 minutes by AggregateQueryStatsJob (current and previous hour recomputed); kept 90 days.
 * The top lists are per node-hour (20 entries), merged at read time: an approximation for long periods.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('query_stats_hourly', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->timestampTz('bucket');
            $table->char('node_id', 26);
            foreach (['total', 'blocked', 'cache', 'upstream', 'auth', 'rewrite', 'errors', 'refused', 'bogus'] as $counter) {
                $table->bigInteger($counter)->default(0);
            }
            $table->json('by_rcode');
            $table->json('by_protocol');
            $table->json('by_qtype');
            $table->integer('latency_p50')->nullable();
            $table->integer('latency_p95')->nullable();
            $table->integer('latency_p99')->nullable();
            $table->json('top_names');
            $table->json('top_clients');
            $table->json('top_blocked');
            $table->unique(['bucket', 'node_id'], 'query_stats_hourly_bucket_node_unique');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('query_stats_hourly');
    }
};
