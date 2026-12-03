<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Modules\Core\Support\Dialect;

/**
 * Contract view read by magic-dns-gateway (docs/07 §2). Never change its columns; add gw_v2_* instead.
 */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement('CREATE VIEW gw_v1_nodes AS SELECT id AS node_id, cluster_id, name, status FROM nodes');

        Dialect::grantGatewayRead('gw_v1_nodes');
    }

    public function down(): void
    {
        DB::statement('DROP VIEW IF EXISTS gw_v1_nodes');
    }
};
