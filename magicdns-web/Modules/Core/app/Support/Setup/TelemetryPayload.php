<?php

declare(strict_types=1);

namespace Modules\Core\Support\Setup;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Settings\GeneralSettings;

/**
 * Exact body of the opt-in anonymous telemetry (docs/16 §8.1, 8-13), shown in the wizard before it is enabled:
 * version, platform and coarse counts only — no names, hosts, IPs, e-mails or zone data.
 */
final class TelemetryPayload
{
    /**
     * @return array<string, mixed>
     */
    public static function build(): array
    {
        return [
            'instance_id' => app(GeneralSettings::class)->instance_id,
            'version' => (string) config('app.version'),
            'php' => PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION,
            'database' => DB::connection()->getDriverName(),
            'os' => PHP_OS_FAMILY,
            // shortcut: counts read other modules' tables directly (no contract needed for a COUNT).
            'zones' => self::bucket('zones'),
            'nodes' => self::bucket('nodes'),
            'users' => self::bucket('users'),
        ];
    }

    /**
     * Order of magnitude, never the exact count.
     */
    private static function bucket(string $table): string
    {
        $count = Schema::hasTable($table) ? DB::table($table)->count() : 0;

        return match (true) {
            $count === 0 => '0',
            $count < 10 => '1-9',
            $count < 100 => '10-99',
            $count < 1000 => '100-999',
            default => '1000+',
        };
    }
}
