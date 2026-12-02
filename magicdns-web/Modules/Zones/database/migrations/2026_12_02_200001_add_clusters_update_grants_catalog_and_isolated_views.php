<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 12 (docs/16 C1, C2, C3, C4, C7): `master` becomes an alias of native, zone↔cluster binding, RFC 2136 grants,
 * catalog membership and isolated views. gw_v1_* are gateway contracts (§2.7): only new columns at the end.
 */
return new class extends Migration
{
    public function up(): void
    {
        // C1: `master` is an input alias only.
        DB::table('zones')->where('type', 'master')->update(['type' => 'native']);

        Schema::create('zone_clusters', function (Blueprint $table): void {
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            $table->foreignUlid('cluster_id')->constrained('clusters')->cascadeOnDelete();
            $table->primary(['zone_id', 'cluster_id']);
        });

        Schema::create('zone_update_grants', function (Blueprint $table): void {
            $table->ulid('id')->primary();
            $table->foreignUlid('zone_id')->constrained('zones')->cascadeOnDelete();
            // Restrict: DeleteTsigKeyAction refuses keys still granted.
            $table->foreignUlid('tsig_key_id')->constrained('tsig_keys')->restrictOnDelete();
            $table->jsonb('types')->nullable();
            $table->string('name_suffix', 255)->nullable();
            $table->timestampsTz();
            $table->unique(['zone_id', 'tsig_key_id', 'name_suffix']);
        });

        Schema::table('zones', function (Blueprint $table): void {
            $table->boolean('in_catalog')->default(true);
        });

        Schema::table('views', function (Blueprint $table): void {
            $table->boolean('inherit_default')->default(true);
        });

        DB::statement('CREATE VIEW gw_v1_zone_clusters AS SELECT zone_id, cluster_id FROM zone_clusters');

        $pgsql = Dialect::isPgsql();
        $types = $pgsql ? "ARRAY(SELECT jsonb_array_elements_text(COALESCE(g.types, '[]'::jsonb)))::text[]" : 'g.types';
        DB::statement(<<<SQL
            CREATE VIEW gw_v1_zone_update_grants AS
            SELECT g.zone_id, k.name AS key_name, k.algorithm, k.secret, {$types} AS types,
                   COALESCE(g.name_suffix, '') AS name_suffix
            FROM zone_update_grants g
            JOIN tsig_keys k ON k.id = g.tsig_key_id
        SQL);

        $this->viewsContract(withIsolated: true);
        Dialect::grantGatewayRead('gw_v1_zone_clusters', 'gw_v1_zone_update_grants', 'gw_v1_views');
    }

    public function down(): void
    {
        $this->viewsContract(withIsolated: false);
        Dialect::grantGatewayRead('gw_v1_views');
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_update_grants');
        DB::statement('DROP VIEW IF EXISTS gw_v1_zone_clusters');
        Schema::table('views', fn (Blueprint $table) => $table->dropColumn('inherit_default'));
        Schema::table('zones', fn (Blueprint $table) => $table->dropColumn('in_catalog'));
        Schema::dropIfExists('zone_update_grants');
        Schema::dropIfExists('zone_clusters');
    }

    /**
     * gw_v1_views keeps its columns; `isolated` (C4) is appended. PostgreSQL replaces in place (grants kept).
     */
    private function viewsContract(bool $withIsolated): void
    {
        $pgsql = Dialect::isPgsql();
        $cidrs = $pgsql ? 'ARRAY(SELECT jsonb_array_elements_text(v.match_cidrs))::text[]' : 'v.match_cidrs';
        $isolated = $withIsolated ? ', NOT v.inherit_default AS isolated' : '';
        $sql = "SELECT v.id AS view_id, v.name, {$cidrs} AS match_cidrs, v.priority{$isolated} FROM views v";

        if ($pgsql && $withIsolated) {
            DB::statement("CREATE OR REPLACE VIEW gw_v1_views AS {$sql}");

            return;
        }

        // Dropping a column (down) or SQLite (no CREATE OR REPLACE VIEW): recreate.
        DB::statement('DROP VIEW IF EXISTS gw_v1_views');
        DB::statement("CREATE VIEW gw_v1_views AS {$sql}");
    }
};
