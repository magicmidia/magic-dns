<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * MySQL/SQLite have no LISTEN/NOTIFY: events without a revision to poll (node commands, views changed, zone removed
 * from nodes) are queued here and the gateway polls gw_v1_node_command_outbox by id (~1 s, docs/12 "Multi-banco").
 * Stays empty on PostgreSQL. gw_v1_* is a gateway contract (ADR-008): never change its columns; add gw_v2_* instead.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('node_command_outbox', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->ulid('node_id')->nullable()->comment('NULL = every node');
            $table->string('command', 64);
            $table->json('payload');
            $table->timestamp('created_at')->useCurrent();
        });

        DB::statement('CREATE VIEW gw_v1_node_command_outbox AS SELECT id, node_id, command, payload, created_at FROM node_command_outbox');

        Dialect::grantGatewayRead('gw_v1_node_command_outbox');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_node_command_outbox');
        Schema::dropIfExists('node_command_outbox');
    }
};
