<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 8 (docs/12 §2.1 and §4): DNSSEC keys, TSIG keys and zone transfer settings.
 * Private material is stored in the KEK envelope (Modules\Core\Support\Secrets), never in clear.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('tsig_keys', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 255)->unique();
            $table->string('algorithm', 20)->default('hmac-sha256');
            $table->text('secret');
            $table->timestampsTz();
        });

        Schema::table('zones', function (Blueprint $table): void {
            $table->smallInteger('dnssec_algorithm')->default(13);
            $table->string('dnssec_denial', 10)->default('nsec3');
            $table->jsonb('transfer_allow')->default(Dialect::jsonDefault('[]'));
            $table->jsonb('also_notify')->default(Dialect::jsonDefault('[]'));
            // Restrict: deleting a key in use must not silently turn TSIG off.
            $table->foreignUlid('transfer_tsig_key_id')->nullable()->constrained('tsig_keys')->restrictOnDelete();
            $table->foreignUlid('tsig_key_id')->nullable()->constrained('tsig_keys')->restrictOnDelete();
        });

        Schema::create('dnssec_keys', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->string('role', 3);
            $table->smallInteger('algorithm');
            $table->integer('key_tag');
            $table->text('public_key');
            $table->text('private_key');
            $table->string('state', 10);
            $table->timestampTz('published_at')->nullable();
            $table->timestampTz('activated_at')->nullable();
            // Stopped signing but still in the DNSKEY RRset (ZSK post-rollover / KSK awaiting DS confirmation).
            $table->timestampTz('inactive_at')->nullable();
            $table->timestampTz('retired_at')->nullable();
            $table->timestampsTz();
            $table->index(['zone_id', 'state'], 'idx_dnssec_keys_zone_state');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('dnssec_keys');
        Schema::table('zones', function (Blueprint $table): void {
            $table->dropConstrainedForeignId('tsig_key_id');
            $table->dropConstrainedForeignId('transfer_tsig_key_id');
            $table->dropColumn(['dnssec_algorithm', 'dnssec_denial', 'transfer_allow', 'also_notify']);
        });
        Schema::dropIfExists('tsig_keys');
    }
};
