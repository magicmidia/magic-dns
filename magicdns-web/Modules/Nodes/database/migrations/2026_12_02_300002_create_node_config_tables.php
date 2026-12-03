<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Node configuration managed by the Control Plane (docs/16 C6): settings per scope (global → cluster → node, a section
 * replaces the whole section), named ACLs and the resolved config per node. gw_v1_node_config is a gateway contract
 * (ADR-008): never change its columns.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('node_settings', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('scope_type', 10);
            // Empty for the global scope: a NULL would let the unique index admit duplicates.
            $table->string('scope_id', 26)->default('');
            $table->string('section', 20);
            $table->jsonb('config');
            $table->char('updated_by', 26)->nullable();
            $table->timestampsTz();
            $table->unique(['scope_type', 'scope_id', 'section'], 'idx_node_settings_scope_section');
        });

        Schema::create('named_acls', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 80)->unique();
            $table->jsonb('cidrs');
            $table->string('description', 255)->nullable();
            $table->timestampsTz();
        });

        Schema::create('node_configs', function (Blueprint $table): void {
            $table->foreignUlid('node_id')->primary()->constrained('nodes')->cascadeOnDelete();
            $table->bigInteger('revision');
            $table->jsonb('config');
            $table->timestampTz('updated_at')->nullable();
        });

        DB::statement('CREATE VIEW gw_v1_node_config AS SELECT node_id, revision, config FROM node_configs');
        Dialect::grantGatewayRead('gw_v1_node_config');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_node_config');
        Schema::dropIfExists('node_configs');
        Schema::dropIfExists('named_acls');
        Schema::dropIfExists('node_settings');
    }
};
