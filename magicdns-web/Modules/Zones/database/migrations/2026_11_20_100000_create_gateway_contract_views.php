<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;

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

        // Latest published revision per zone: what a node must serve. MySQL/SQLite have no DISTINCT ON:
        // same rows through the (zone_id, serial) unique index.
        DB::statement(Dialect::isPgsql() ? <<<'SQL'
            CREATE VIEW gw_v1_zone_snapshot AS
            SELECT DISTINCT ON (r.zone_id) r.zone_id, z.view_id, z.name AS zone_name, r.serial, r.snapshot
            FROM zone_revisions r
            JOIN zones z ON z.id = r.zone_id
            ORDER BY r.zone_id, r.serial DESC
        SQL : <<<'SQL'
            CREATE VIEW gw_v1_zone_snapshot AS
            SELECT r.zone_id, z.view_id, z.name AS zone_name, r.serial, r.snapshot
            FROM zone_revisions r
            JOIN zones z ON z.id = r.zone_id
            WHERE r.serial = (SELECT MAX(r2.serial) FROM zone_revisions r2 WHERE r2.zone_id = r.zone_id)
        SQL);

        Dialect::grantGatewayRead('gw_v1_zone_snapshot', 'gw_v1_zone_revisions');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_snapshot');
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_revisions');
    }
};
