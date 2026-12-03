<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Add-server form (M-SRV, docs/16 C32): declared roles (authoritative_primary | authoritative_secondary | recursive |
 * filter; null = derived from the driver's capabilities) and the steps Transferência / Resolução / Protocolos as
 * declared ({transfer: {...}, resolution: {...}, protocols: {...}}). For magic-dnsd the applicable fields also go to
 * the node-scope node-config sections; for external engines they are informative.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('nodes', function (Blueprint $table): void {
            $table->json('server_roles')->nullable();
            $table->json('service')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('nodes', function (Blueprint $table): void {
            $table->dropColumn(['server_roles', 'service']);
        });
    }
};
