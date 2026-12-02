<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 10 (docs/14 §1 and §3): split-horizon contract view, views change notification and the A/AAAA → PTR link.
 * gw_v1_views is a gateway contract (ADR-008): never change its columns; add gw_v2_* instead.
 */
return new class extends Migration
{
    public function up(): void
    {
        // MySQL/SQLite have no arrays: match_cidrs stays the JSON text (`["10.0.0.0/8"]`), docs/12 "Multi-banco".
        DB::statement(Dialect::isPgsql() ? <<<'SQL'
            CREATE VIEW gw_v1_views AS
            SELECT v.id AS view_id, v.name,
                   ARRAY(SELECT jsonb_array_elements_text(v.match_cidrs))::text[] AS match_cidrs, v.priority
            FROM views v
        SQL : 'CREATE VIEW gw_v1_views AS SELECT v.id AS view_id, v.name, v.match_cidrs, v.priority FROM views v');

        Dialect::grantGatewayRead('gw_v1_views');

        if (Dialect::isPgsql()) {
            $this->createNotifyTrigger();
        }

        Schema::table('records', function (Blueprint $table): void {
            // PTR created by "create PTR" on an A/AAAA (docs/14 §3); deleting the A/AAAA removes it.
            $table->foreignUlid('ptr_for_record_id')->nullable()->constrained('records')->nullOnDelete();
        });
    }

    /**
     * NOTIFY is delivered on commit only, so the gateway never sees an uncommitted view set (docs/14 §1). Other
     * dialects: the gateway polls (docs/16 §8.2).
     */
    private function createNotifyTrigger(): void
    {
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
    }

    public function down(): void
    {
        Schema::table('records', function (Blueprint $table): void {
            $table->dropConstrainedForeignId('ptr_for_record_id');
        });
        if (Dialect::isPgsql()) {
            DB::statement('DROP TRIGGER IF EXISTS views_changed ON views');
            DB::statement('DROP FUNCTION IF EXISTS magicdns_notify_views_changed()');
        }
        DB::statement('DROP VIEW IF EXISTS gw_v1_views');
    }
};
