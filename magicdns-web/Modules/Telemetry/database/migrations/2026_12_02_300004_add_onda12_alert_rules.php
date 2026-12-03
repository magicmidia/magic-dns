<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * docs/16 C11: categories fed by node alerts (heartbeat) and by the new detectors. The expiry detectors pick warn or
 * crit per condition; the rule severity is the fallback of node alerts without a known one.
 */
return new class extends Migration
{
    private const array RULES = [
        'upstream_down' => 'warn',
        'cache_exhausted' => 'warn',
        'tls_cert_expiring' => 'warn',
        'dnssec_key_expiring' => 'warn',
        'dnssec_resign_late' => 'crit',
        'tsig_rotation_due' => 'warn',
        'config_rejected' => 'warn',
    ];

    public function up(): void
    {
        foreach (self::RULES as $category => $severity) {
            DB::table('alert_rules')->insertOrIgnore([
                'id' => strtolower((string) Str::ulid()), 'category' => $category, 'severity' => $severity, 'enabled' => true,
                'thresholds' => '{}', 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
    }

    public function down(): void
    {
        DB::table('alert_rules')->whereIn('category', array_keys(self::RULES))->delete();
    }
};
