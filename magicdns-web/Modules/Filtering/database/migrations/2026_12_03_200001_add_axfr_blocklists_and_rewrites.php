<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 12, mock items (docs/16 C37, C40): blocklists fetched by AXFR from an RPZ primary with an action per list, and
 * internal-DNS rewrites with target nodes and client group (policy).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('blocklists', function (Blueprint $table): void {
            $table->string('source_url', 512)->nullable()->change();
            $table->string('source', 5)->default('url');
            $table->string('axfr_server', 255)->nullable();
            $table->string('axfr_zone', 255)->nullable();
            // tsig_keys.id (Zones; no FK across modules: a missing key fails the fetch with a message).
            $table->char('axfr_tsig_key_id', 26)->nullable();
            // nxdomain | nodata | redirect | log_only; null = the block mode of the policy.
            $table->string('action', 10)->nullable();
        });

        Schema::create('filter_rewrites', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('domain', 253);
            $table->string('answer', 253);
            // Client group = a filtering policy; null = every client.
            $table->foreignUlid('policy_id')->nullable()->constrained('filter_policies')->cascadeOnDelete();
            // nodes.id; [] = every node.
            $table->jsonb('node_ids')->default(Dialect::jsonDefault('[]'));
            $table->boolean('enabled')->default(true);
            $table->string('comment', 255)->nullable();
            $table->timestampsTz();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('filter_rewrites');
        Schema::table('blocklists', function (Blueprint $table): void {
            $table->dropColumn(['source', 'axfr_server', 'axfr_zone', 'axfr_tsig_key_id', 'action']);
        });
    }
};
