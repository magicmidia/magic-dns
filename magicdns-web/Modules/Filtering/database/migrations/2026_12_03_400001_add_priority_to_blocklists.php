<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Onda 12 (M-CFG-SEG "ordem"): blocklist order, lower first. The first list that blocks a name is the one the node
 * reports (and the RPZ export keeps); existing lists keep their current order (by id).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('blocklists', function (Blueprint $table): void {
            $table->integer('priority')->default(0);
        });

        foreach (DB::table('blocklists')->orderBy('id')->pluck('id') as $i => $id) {
            DB::table('blocklists')->where('id', $id)->update(['priority' => ($i + 1) * 10]);
        }
    }

    public function down(): void
    {
        Schema::table('blocklists', function (Blueprint $table): void {
            $table->dropColumn('priority');
        });
    }
};
