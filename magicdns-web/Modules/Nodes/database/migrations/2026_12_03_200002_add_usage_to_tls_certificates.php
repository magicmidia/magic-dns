<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;

/**
 * docs/16 C36: what each certificate serves (dot | doh | doq | xot). Informative: nodes still pick the certificate of
 * their cluster (gw_v1 contract unchanged).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('tls_certificates', function (Blueprint $table): void {
            $table->jsonb('usage')->default(Dialect::jsonDefault('[]'));
        });
    }

    public function down(): void
    {
        Schema::table('tls_certificates', fn (Blueprint $table) => $table->dropColumn('usage'));
    }
};
