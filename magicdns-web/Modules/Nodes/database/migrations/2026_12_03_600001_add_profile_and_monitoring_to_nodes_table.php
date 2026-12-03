<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Server detail and form (docs/16 C32): label, location, environment and monitoring settings
 * ({interval_seconds, timeout_ms, test_query, lag_threshold_seconds, alert, withdraw_ns}); monitoring_state is what
 * MonitorNodesJob keeps ({failures, checked_at, last_error, withdrawn: [...], withdrawn_at}).
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('nodes', function (Blueprint $table): void {
            $table->string('label', 120)->nullable();
            $table->string('location', 120)->nullable();
            // production | staging | development | lab
            $table->string('environment', 20)->nullable();
            $table->json('monitoring')->nullable();
            $table->json('monitoring_state')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('nodes', function (Blueprint $table): void {
            $table->dropColumn(['label', 'location', 'environment', 'monitoring', 'monitoring_state']);
        });
    }
};
