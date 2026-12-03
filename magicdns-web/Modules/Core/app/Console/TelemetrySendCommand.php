<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Http;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Support\Setup\TelemetryPayload;
use Throwable;

/**
 * Opt-in anonymous telemetry (docs/16 §8.1, 8-13): POSTs TelemetryPayload (the exact body the wizard showed) to
 * MAGICDNS_TELEMETRY_URL, only when enabled and the URL is set. Weekly.
 */
final class TelemetrySendCommand extends Command
{
    protected $signature = 'magicdns:telemetry:send';

    protected $description = 'Sends the opt-in anonymous usage telemetry (only when enabled and MAGICDNS_TELEMETRY_URL is set)';

    public function handle(GeneralSettings $settings): int
    {
        $url = (string) config('services.magicdns_telemetry.url');
        if (! $settings->telemetry_enabled || $url === '') {
            $this->line('Telemetry disabled: nothing sent.');

            return self::SUCCESS;
        }

        try {
            Http::timeout(10)->connectTimeout(5)->post($url, TelemetryPayload::build())->throw();
        } catch (Throwable $e) {
            $this->warn('Telemetry not sent: '.class_basename($e));

            return self::FAILURE;
        }
        $this->info('Telemetry sent.');

        return self::SUCCESS;
    }
}
