<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * DDL de referência: docs/03_DATA_AND_SYNC_SPEC.md §2.1 (views, zones, records, zone_revisions).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('views', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 80)->unique();
            $table->jsonb('match_cidrs')->default(Dialect::jsonDefault('[]'));
            $table->integer('priority')->default(100);
            $table->timestampTz('created_at')->useCurrent();
        });

        Schema::create('zones', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('view_id')->constrained('views')->restrictOnDelete();
            $table->string('name', 255);
            $table->string('type', 20)->default('native');
            $table->bigInteger('serial')->default(1);
            $table->string('soa_primary_ns', 255)->nullable();
            $table->string('soa_admin_email', 255)->nullable();
            $table->integer('soa_refresh')->default(3600);
            $table->integer('soa_retry')->default(600);
            $table->integer('soa_expire')->default(1209600);
            $table->integer('soa_minimum')->default(300);
            $table->boolean('dnssec_enabled')->default(false);
            $table->jsonb('forwarders')->nullable()->default(Dialect::jsonDefault('[]'));
            $table->jsonb('masters')->nullable()->default(Dialect::jsonDefault('[]'));
            $table->jsonb('metadata')->default(Dialect::jsonDefault('{}'));
            $table->timestampsTz();
            $table->unique(['view_id', 'name']);
        });

        Schema::create('records', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->string('name', 255);
            $table->string('type', 16);
            $table->text('content');
            $table->integer('ttl')->default(300);
            $table->integer('priority')->nullable();
            $table->integer('weight')->nullable();
            $table->integer('port')->nullable();
            $table->boolean('disabled')->default(false);
            $table->string('comment', 255)->nullable();
            $table->timestampsTz();
            $table->index(['zone_id', 'name', 'type'], 'idx_records_zone_name_type');
        });

        Schema::create('zone_revisions', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->bigInteger('serial');
            $table->jsonb('snapshot');
            $table->jsonb('diff_summary')->nullable();
            $table->char('created_by', 26)->nullable();
            $table->timestampTz('created_at')->useCurrent();
            // Unique: delta catch-up (StreamZoneDeltas) addresses revisions by serial.
            $table->unique(['zone_id', 'serial'], 'idx_zone_revisions_zone_serial');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('zone_revisions');
        Schema::dropIfExists('records');
        Schema::dropIfExists('zones');
        Schema::dropIfExists('views');
    }
};
