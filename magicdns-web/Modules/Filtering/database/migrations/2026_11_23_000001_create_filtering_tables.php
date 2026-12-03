<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * DDL de referência: docs/03_DATA_AND_SYNC_SPEC.md §4, adaptado ao contrato docs/10_FILTRAGEM.md.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('blocklists', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120);
            $table->string('source_url', 512);
            $table->string('format', 20);
            $table->boolean('enabled')->default(true);
            $table->integer('rules_count')->default(0);
            $table->string('etag', 255)->nullable();
            $table->string('last_modified', 64)->nullable();
            $table->char('checksum_sha256', 64)->nullable();
            $table->integer('refresh_interval_minutes')->default(720);
            $table->timestampTz('last_fetched_at')->nullable();
            $table->string('last_error', 500)->nullable();
            $table->string('catalog_key', 64)->nullable()->unique();
            $table->timestampsTz();
        });

        // Separate table so Blocklist models never load the (possibly multi-MB) normalized text.
        Schema::create('blocklist_contents', function (Blueprint $table): void {
            $table->foreignUlid('blocklist_id')->primary()->constrained('blocklists')->cascadeOnDelete();
            $table->char('sha256', 64);
            $table->text('content');
            $table->timestampTz('updated_at')->useCurrent();
        });

        Schema::create('filter_policies', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120)->unique();
            $table->integer('priority')->default(100);
            $table->jsonb('target_cidrs_v4')->default(Dialect::jsonDefault('[]'));
            $table->jsonb('target_cidrs_v6')->default(Dialect::jsonDefault('[]'));
            $table->jsonb('target_macs')->default(Dialect::jsonDefault('[]'));
            $table->string('block_mode', 20)->default('zero_ip');
            $table->ipAddress('custom_block_ipv4')->nullable();
            $table->ipAddress('custom_block_ipv6')->nullable();
            $table->boolean('safe_search_enabled')->default(false);
            $table->jsonb('blocked_services')->default(Dialect::jsonDefault('[]'));
            $table->jsonb('blocklist_ids')->default(Dialect::jsonDefault('[]'));
            // Local terms: {timezone, days: {mon: [["08:00","18:00"]], …}}; null = always active.
            $table->jsonb('schedule')->nullable();
            $table->boolean('enabled')->default(true);
            $table->timestampsTz();
        });

        Schema::create('filter_rules', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('policy_id')->nullable()->constrained('filter_policies')->cascadeOnDelete();
            $table->string('action', 10);
            $table->string('match_type', 15);
            $table->string('pattern', 512);
            $table->string('comment', 255)->nullable();
            $table->boolean('enabled')->default(true);
            $table->timestampsTz();
            $table->index('policy_id');
        });

        Schema::create('filter_bundles', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->bigInteger('revision')->unique();
            $table->jsonb('bundle');
            $table->timestampTz('created_at')->useCurrent();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('filter_bundles');
        Schema::dropIfExists('filter_rules');
        Schema::dropIfExists('filter_policies');
        Schema::dropIfExists('blocklist_contents');
        Schema::dropIfExists('blocklists');
    }
};
