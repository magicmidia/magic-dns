<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/**
 * Contract views read by magic-dns-gateway (docs/12 §2.2 and §4). Never change their columns; add gw_v2_* instead.
 * `private_key`/`secret` stay in the KEK envelope: the gateway decrypts with MAGICDNS_GATEWAY_SECRETS_KEY.
 */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_dnssec_keys AS
            SELECT k.zone_id, k.id AS key_id, k.role, k.algorithm, k.key_tag, k.public_key, k.private_key, k.state
            FROM dnssec_keys k
            JOIN zones z ON z.id = k.zone_id
            WHERE z.dnssec_enabled AND k.state IN ('published', 'active')
        SQL);

        DB::statement('CREATE VIEW gw_v1_tsig_keys AS SELECT id AS key_id, name, algorithm, secret FROM tsig_keys');

        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        DB::statement('GRANT SELECT ON gw_v1_dnssec_keys, gw_v1_tsig_keys TO magicdns_gateway_ro');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_tsig_keys');
        DB::statement('DROP VIEW IF EXISTS gw_v1_dnssec_keys');
    }
};
