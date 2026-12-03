<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Modules\Core\Support\Dialect;

/**
 * Onda 12, mock items (docs/16 C26, C31, C34, C35, C37): record templates, two-step publication and
 * approval, per-zone DNSSEC policy, HSM/offline keys, EPP registries and TSIG rotation. gw_v1_* are gateway contracts
 * (§2.7): new views, and new columns only at the end of existing ones.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('record_templates', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120)->unique();
            $table->string('description', 500)->nullable();
            // [{name, type, content, ttl?, priority?}] — `{zone}` is replaced by the zone name.
            $table->jsonb('records')->default(Dialect::jsonDefault('[]'));
            $table->timestampsTz();
        });

        Schema::table('zones', function (Blueprint $table): void {
            $table->foreignUlid('record_template_id')->nullable()->constrained('record_templates')->nullOnDelete();
            $table->string('publish_mode', 6)->default('auto');
            $table->boolean('critical')->default(false);
            $table->string('visibility', 8)->default('external');
            $table->string('dnssec_key_model', 7)->default('ksk_zsk');
            $table->boolean('dnssec_nsec3_optout')->default(false);
            $table->smallInteger('dnssec_nsec3_iterations')->default(0);
            $table->smallInteger('dnssec_signature_validity_days')->default(14);
            $table->smallInteger('dnssec_resign_before_days')->default(12);
            $table->integer('dnssec_dnskey_ttl')->default(3600);
            $table->boolean('dnssec_publish_cds')->default(false);
            $table->string('dnssec_key_storage', 8)->default('database');
            $table->timestampTz('ds_submitted_at')->nullable();
        });

        Schema::create('zone_change_requests', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->char('requested_by', 26)->nullable();
            $table->string('status', 10)->default('pending');
            // Published records the request was made against, the records it publishes and the diff between them.
            $table->jsonb('base_records');
            $table->jsonb('records');
            $table->jsonb('diff');
            $table->string('comment', 500)->nullable();
            $table->char('decided_by', 26)->nullable();
            $table->timestampTz('decided_at')->nullable();
            $table->timestampsTz();
            $table->index(['zone_id', 'status']);
        });

        Schema::table('dnssec_keys', function (Blueprint $table): void {
            // database | pkcs11 (private_key = plain CKA_LABEL) | offline (KSK kept elsewhere; private_key = '').
            $table->string('storage', 8)->default('database');
        });

        Schema::create('dnssec_offline_signatures', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->integer('key_tag');
            // RRSIG RDATA (wire) in base64, made by the offline KSK over the DNSKEY RRset.
            $table->text('rrsig');
            $table->timestampTz('inception_at');
            $table->timestampTz('expires_at');
            $table->timestampTz('created_at')->useCurrent();
        });

        Schema::create('epp_registries', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->string('name', 120)->unique();
            $table->string('host', 255);
            $table->integer('port')->default(700);
            $table->string('username', 120);
            $table->text('password');
            // Zone suffixes served by this registry (e.g. ["br.", "com.br."]).
            $table->jsonb('suffixes')->default(Dialect::jsonDefault('[]'));
            $table->timestampTz('last_used_at')->nullable();
            $table->string('last_error', 500)->nullable();
            $table->timestampsTz();
        });

        Schema::table('tsig_keys', function (Blueprint $table): void {
            $table->timestampTz('rotated_at')->nullable();
        });

        // docs/16 §2.7 (C31/B12): written by the Control Plane (driver pushes = `sync`) and by the gateway (`xfr` log
        // entries; INSERT granted by Telemetry's system_logs migration). No FKs: rows outlive zones and nodes. The
        // gateway supplies the ULID `id`; serials are signed BIGINT (MySQL gateway contract).
        Schema::create('zone_transfers', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->char('zone_id', 26)->nullable();
            $table->string('zone_name', 255);
            $table->string('kind', 10);
            $table->char('node_id', 26)->nullable();
            $table->string('peer', 255)->nullable();
            $table->bigInteger('from_serial')->nullable();
            $table->bigInteger('to_serial')->nullable();
            $table->bigInteger('duration_ms')->nullable();
            $table->string('status', 10);
            $table->text('message')->nullable();
            $table->timestampTz('created_at')->useCurrent();
            $table->index('created_at');
            $table->index(['zone_id', 'created_at']);
        });

        $this->seedTemplates();
        $this->contracts(up: true);
    }

    public function down(): void
    {
        $this->contracts(up: false);
        Schema::dropIfExists('zone_transfers');
        Schema::table('tsig_keys', fn (Blueprint $table) => $table->dropColumn('rotated_at'));
        Schema::dropIfExists('epp_registries');
        Schema::dropIfExists('dnssec_offline_signatures');
        Schema::table('dnssec_keys', fn (Blueprint $table) => $table->dropColumn('storage'));
        Schema::dropIfExists('zone_change_requests');
        Schema::table('zones', function (Blueprint $table): void {
            $table->dropConstrainedForeignId('record_template_id');
            $table->dropColumn([
                'publish_mode', 'critical', 'visibility', 'dnssec_key_model', 'dnssec_nsec3_optout', 'dnssec_nsec3_iterations',
                'dnssec_signature_validity_days', 'dnssec_resign_before_days', 'dnssec_dnskey_ttl', 'dnssec_publish_cds',
                'dnssec_key_storage', 'ds_submitted_at',
            ]);
        });
        Schema::dropIfExists('record_templates');
    }

    private function contracts(bool $up): void
    {
        if (! $up) {
            DB::statement('DROP VIEW IF EXISTS gw_v1_dnssec_offline_signatures');
            DB::statement('DROP VIEW IF EXISTS gw_v1_zone_dnssec_policy');
            $this->keysView(withStorage: false);

            return;
        }

        // §2.7: one row per signed zone; zone without a row = the gateway's defaults.
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_zone_dnssec_policy AS
            SELECT z.id AS zone_id, z.dnssec_algorithm AS algorithm, z.dnssec_key_model AS key_model,
                   CASE WHEN z.dnssec_denial = 'nsec3' AND z.dnssec_nsec3_optout THEN 'nsec3_optout' ELSE z.dnssec_denial END AS denial,
                   z.dnssec_nsec3_iterations AS nsec3_iterations, z.dnssec_signature_validity_days AS signature_validity_days,
                   z.dnssec_resign_before_days AS resign_before_days, z.dnssec_dnskey_ttl AS dnskey_ttl,
                   z.dnssec_publish_cds AS publish_cds
            FROM zones z
            WHERE z.dnssec_enabled
        SQL);
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_dnssec_offline_signatures AS
            SELECT s.zone_id, s.rrsig FROM dnssec_offline_signatures s
        SQL);
        $this->keysView(withStorage: true);

        Dialect::grantGatewayRead('gw_v1_zone_dnssec_policy', 'gw_v1_dnssec_offline_signatures', 'gw_v1_dnssec_keys');
    }

    /**
     * gw_v1_dnssec_keys keeps its columns; `storage` is appended. PostgreSQL replaces in place (grants kept).
     */
    private function keysView(bool $withStorage): void
    {
        $storage = $withStorage ? ', k.storage' : '';
        $sql = <<<SQL
            SELECT k.zone_id, k.id AS key_id, k.role, k.algorithm, k.key_tag, k.public_key, k.private_key, k.state{$storage}
            FROM dnssec_keys k
            JOIN zones z ON z.id = k.zone_id
            WHERE z.dnssec_enabled AND k.state IN ('published', 'active')
        SQL;

        if (Dialect::isPgsql() && $withStorage) {
            DB::statement("CREATE OR REPLACE VIEW gw_v1_dnssec_keys AS {$sql}");

            return;
        }
        DB::statement('DROP VIEW IF EXISTS gw_v1_dnssec_keys');
        DB::statement("CREATE VIEW gw_v1_dnssec_keys AS {$sql}");
        Dialect::grantGatewayRead('gw_v1_dnssec_keys');
    }

    /**
     * docs/16 C26 seeds: corporate e-mail, basic web and /24 reverse.
     */
    private function seedTemplates(): void
    {
        $templates = [
            ['E-mail corporativo', 'MX, SPF, DMARC e autoconfiguração de e-mail.', [
                ['name' => '@', 'type' => 'MX', 'content' => 'mail.{zone}', 'priority' => 10],
                ['name' => 'mail', 'type' => 'A', 'content' => '192.0.2.10'],
                ['name' => '@', 'type' => 'TXT', 'content' => '"v=spf1 mx -all"'],
                ['name' => '_dmarc', 'type' => 'TXT', 'content' => '"v=DMARC1; p=quarantine; rua=mailto:dmarc@{zone}"'],
                ['name' => 'autoconfig', 'type' => 'CNAME', 'content' => 'mail.{zone}'],
            ]],
            ['Web básico', 'Apex e www apontando para o servidor web.', [
                ['name' => '@', 'type' => 'A', 'content' => '192.0.2.20'],
                ['name' => 'www', 'type' => 'CNAME', 'content' => '{zone}'],
            ]],
            ['Reversa /24', 'PTR de exemplo para uma zona in-addr.arpa de /24.', [
                ['name' => '1', 'type' => 'PTR', 'content' => 'gw.example.com.'],
            ]],
        ];

        foreach ($templates as [$name, $description, $records]) {
            DB::table('record_templates')->insert([
                'id' => strtolower((string) Str::ulid()), 'name' => $name, 'description' => $description,
                'records' => json_encode($records, JSON_THROW_ON_ERROR), 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
    }
};
