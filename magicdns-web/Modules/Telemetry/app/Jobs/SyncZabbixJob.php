<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Telemetry\Models\Integration;
use Modules\Telemetry\Support\Integrations\IntegrationSync;

/**
 * Every minute while the Zabbix integration is enabled (docs/16 C29): hosts/items + current values.
 */
final class SyncZabbixJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $uniqueFor = 120;

    public static function enabled(): bool
    {
        return Integration::query()->where('type', 'zabbix')->where('enabled', true)->exists();
    }

    public function handle(): void
    {
        $zabbix = Integration::ofType('zabbix');
        if ($zabbix !== null && $zabbix->enabled) {
            IntegrationSync::run($zabbix);
        }
    }
}
