<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * docs/13 §2: detector `driver_sync` (zone push to an external node failed after its retries).
 */
return new class extends Migration
{
    public function up(): void
    {
        DB::table('alert_rules')->insertOrIgnore([
            'id' => strtolower((string) Str::ulid()), 'category' => 'driver_sync', 'severity' => 'warn', 'enabled' => true,
            'thresholds' => json_encode(['escalate_after_minutes' => 30], JSON_THROW_ON_ERROR), 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function down(): void
    {
        DB::table('alert_rules')->where('category', 'driver_sync')->delete();
    }
};
