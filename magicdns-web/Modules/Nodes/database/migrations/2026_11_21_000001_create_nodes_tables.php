<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * DDL de referência: docs/03_DATA_AND_SYNC_SPEC.md §2.1 (clusters, nodes, node_zone_sync) + docs/07 (registro e CA).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('clusters', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 100)->unique();
            $table->text('description')->nullable();
            $table->integer('default_ttl')->default(300);
            $table->ipAddress('anycast_ipv4')->nullable();
            $table->ipAddress('anycast_ipv6')->nullable();
            $table->timestampsTz();
        });

        Schema::create('nodes', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('cluster_id')->nullable()->constrained('clusters')->nullOnDelete();
            $table->string('name', 100)->unique();
            $table->string('role', 20);
            $table->string('driver_type', 30)->default('magic-dns');
            $table->string('sync_mode', 20)->default('managed');
            // Nullable (DDL says NOT NULL): magic-dnsd dials out to the gateway and exposes no endpoint.
            $table->string('endpoint', 255)->nullable();
            $table->ipAddress('ipv4')->nullable();
            $table->ipAddress('ipv6')->nullable();
            $table->text('credentials_encrypted')->nullable();
            $table->jsonb('capabilities')->default(Dialect::jsonDefault('{}'));
            $table->string('status', 20)->default('pending');
            $table->string('version', 50)->nullable();
            $table->timestampTz('last_heartbeat_at')->nullable();
            $table->timestampsTz();
            $table->index(['cluster_id', 'status'], 'idx_nodes_cluster_status');
            $table->index('driver_type', 'idx_nodes_driver');
        });

        Schema::create('node_zone_sync', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('node_id')->constrained('nodes')->cascadeOnDelete();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->bigInteger('synced_serial')->default(0);
            $table->string('status', 20)->default('pending');
            $table->integer('lag_ms')->nullable()->default(0);
            $table->integer('retry_count')->default(0);
            $table->text('last_error')->nullable();
            $table->timestampTz('synced_at')->nullable();
            $table->timestampTz('updated_at')->useCurrent();
            $table->unique(['node_id', 'zone_id']);
        });

        Schema::create('node_registration_tokens', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->char('token_hash', 64)->unique();
            $table->string('name', 100)->nullable();
            $table->foreignUlid('cluster_id')->nullable()->constrained('clusters')->nullOnDelete();
            $table->timestampTz('expires_at');
            $table->timestampTz('used_at')->nullable();
            $table->foreignUlid('node_id')->nullable()->constrained('nodes')->nullOnDelete();
            $table->char('created_by', 26)->nullable();
            $table->timestampsTz();
        });

        // Single active row: the internal CA (docs/06 Onda 3).
        Schema::create('certificate_authorities', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->text('certificate_pem');
            $table->text('private_key_encrypted');
            $table->bigInteger('next_serial');
            $table->timestampsTz();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('certificate_authorities');
        Schema::dropIfExists('node_registration_tokens');
        Schema::dropIfExists('node_zone_sync');
        Schema::dropIfExists('nodes');
        Schema::dropIfExists('clusters');
    }
};
