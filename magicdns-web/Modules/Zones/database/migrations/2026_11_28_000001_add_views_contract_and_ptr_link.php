<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Onda 10 (docs/14 §1 and §3): split-horizon contract view, views change notification and the A/AAAA → PTR link.
 * gw_v1_views is a gateway contract (ADR-008): never change its columns; add gw_v2_* instead.
 */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement(<<<'SQL'
            CREATE VIEW gw_v1_views AS
            SELECT v.id AS view_id, v.name,
                   ARRAY(SELECT jsonb_array_elements_text(v.match_cidrs))::text[] AS match_cidrs, v.priority
            FROM views v
        SQL);

        DB::statement(<<<'SQL'
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'magicdns_gateway_ro') THEN
                    CREATE ROLE magicdns_gateway_ro NOLOGIN;
                END IF;
            END $$
        SQL);
        DB::statement('GRANT SELECT ON gw_v1_views TO magicdns_gateway_ro');

        // NOTIFY is delivered on commit only, so the gateway never sees an uncommitted view set (docs/14 §1).
        DB::statement(<<<'SQL'
            CREATE OR REPLACE FUNCTION magicdns_notify_views_changed() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM pg_notify('magicdns_views_changed', '{}');
                RETURN NULL;
            END $$
        SQL);
        DB::statement(<<<'SQL'
            CREATE TRIGGER views_changed AFTER INSERT OR UPDATE OR DELETE ON views
            FOR EACH STATEMENT EXECUTE FUNCTION magicdns_notify_views_changed()
        SQL);

        Schema::table('records', function (Blueprint $table): void {
            // PTR created by "create PTR" on an A/AAAA (docs/14 §3); deleting the A/AAAA removes it.
            $table->foreignUlid('ptr_for_record_id')->nullable()->constrained('records')->nullOnDelete();
        });
    }

    public function down(): void
    {
        Schema::table('records', function (Blueprint $table): void {
            $table->dropConstrainedForeignId('ptr_for_record_id');
        });
        DB::statement('DROP TRIGGER IF EXISTS views_changed ON views');
        DB::statement('DROP FUNCTION IF EXISTS magicdns_notify_views_changed()');
        DB::statement('DROP VIEW IF EXISTS gw_v1_views');
    }
};
