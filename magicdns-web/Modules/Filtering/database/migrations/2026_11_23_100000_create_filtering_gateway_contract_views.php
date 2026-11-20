<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/**
 * Contract views read by magic-dns-gateway (docs/10 §3, ADR-008). Never change their columns; add gw_v2_* instead.
 * Covered by FilteringGatewayContractTest.
 */
return new class extends Migration
{
    public function up(): void
    {
        // One row: the latest bundle.
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_filter_bundle AS
            SELECT revision, bundle FROM filter_bundles ORDER BY revision DESC LIMIT 1
        SQL);

        // Normalized lists referenced by the latest bundle.
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_blocklists AS
            SELECT c.blocklist_id::char(26) AS id, c.sha256::char(64) AS sha256, c.content
            FROM blocklist_contents c
            WHERE c.blocklist_id IN (
                SELECT jsonb_array_elements(b.bundle->'blocklists')->>'id' FROM gw_v1_filter_bundle b
            )
        SQL);

        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        DB::statement('GRANT SELECT ON gw_v1_filter_bundle, gw_v1_blocklists TO magicdns_gateway_ro');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_blocklists');
        DB::statement('DROP VIEW IF EXISTS gw_v1_filter_bundle');
    }
};
