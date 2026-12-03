<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 8: DoH/DoT/DoQ Client ID targets (docs/10 §1, docs/12 §5).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('filter_policies', function (Blueprint $table): void {
            $table->jsonb('target_client_ids')->default(Dialect::jsonDefault('[]'));
        });
    }

    public function down(): void
    {
        Schema::table('filter_policies', function (Blueprint $table): void {
            $table->dropColumn('target_client_ids');
        });
    }
};
