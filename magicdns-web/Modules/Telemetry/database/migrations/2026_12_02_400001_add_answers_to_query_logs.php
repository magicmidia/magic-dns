<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * Onda 12 (docs/16 C10, §2.7): answer RDATAs and the EDE code sent, at the END of query_logs (the gateway's COPY
 * lists them). Old nodes/gateways write NULL. On PostgreSQL the parent is altered, so every partition gets them.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (Dialect::isPgsql()) {
            DB::statement('ALTER TABLE query_logs ADD COLUMN answers text[] NULL, ADD COLUMN ede_code smallint NULL');

            return;
        }

        Schema::table('query_logs', function (Blueprint $table): void {
            $table->json('answers')->nullable();
            $table->smallInteger('ede_code')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('query_logs', function (Blueprint $table): void {
            $table->dropColumn(['answers', 'ede_code']);
        });
    }
};
