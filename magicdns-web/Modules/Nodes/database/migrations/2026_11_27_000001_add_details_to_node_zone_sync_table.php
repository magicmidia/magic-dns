<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * docs/13 §3: what an external engine reports about a linked zone (e.g. `ds` after enableDnssec on PowerDNS).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('node_zone_sync', function (Blueprint $table): void {
            $table->jsonb('details')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('node_zone_sync', function (Blueprint $table): void {
            $table->dropColumn('details');
        });
    }
};
