<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Onda 8 (docs/12 §5): node TLS certificates (DoT/DoH/DoQ), ACME or custom, plus the ACME account per directory.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('tls_certificates', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120);
            $table->jsonb('domains')->default('[]');
            $table->string('source', 10);
            // Null = every node without a certificate of its own cluster.
            $table->foreignUlid('cluster_id')->nullable()->constrained('clusters')->cascadeOnDelete();
            $table->text('cert_pem')->nullable();
            // KEK envelope (AAD `tls:<id>`) of the PKCS#8 PEM key.
            $table->text('private_key')->nullable();
            $table->timestampTz('not_after')->nullable();
            $table->string('status', 10)->default('pending');
            $table->text('last_error')->nullable();
            $table->timestampsTz();
        });

        Schema::create('acme_accounts', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('directory_url', 255)->unique();
            $table->string('kid', 255)->nullable();
            // Laravel `encrypted` cast (APP_KEY): only the Control Plane uses it.
            $table->text('private_key');
            $table->timestampsTz();
        });

        // Contract view (docs/12 §5): only certificates that can be served.
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_tls_certificates AS
            SELECT id AS cert_id, cluster_id, cert_pem, private_key, not_after
            FROM tls_certificates
            WHERE cert_pem IS NOT NULL AND private_key IS NOT NULL
        SQL);
        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        DB::statement('GRANT SELECT ON gw_v1_tls_certificates TO magicdns_gateway_ro');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_tls_certificates');
        Schema::dropIfExists('acme_accounts');
        Schema::dropIfExists('tls_certificates');
    }
};
