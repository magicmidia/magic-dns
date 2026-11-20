<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/**
 * Contract views read by magic-dns-gateway (ADR-008, docs/03 §2.2). Version suffix = contract version:
 * never change a published view's columns; add gw_v2_* instead. Covered by GatewayContractTest.
 *
 * Role magicdns_gateway_ro is NOLOGIN; operators create a login user and `GRANT magicdns_gateway_ro TO <user>`.
 */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_zone_revisions AS
            SELECT r.zone_id, z.view_id, z.name AS zone_name, r.serial, r.snapshot, r.created_at
            FROM zone_revisions r
            JOIN zones z ON z.id = r.zone_id
        SQL);

        // Latest published revision per zone: what a node must serve.
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_zone_snapshot AS
            SELECT DISTINCT ON (r.zone_id) r.zone_id, z.view_id, z.name AS zone_name, r.serial, r.snapshot
            FROM zone_revisions r
            JOIN zones z ON z.id = r.zone_id
            ORDER BY r.zone_id, r.serial DESC
        SQL);

        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        DB::statement('GRANT SELECT ON gw_v1_zone_snapshot, gw_v1_zone_revisions TO magicdns_gateway_ro');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_snapshot');
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_revisions');
    }
};
