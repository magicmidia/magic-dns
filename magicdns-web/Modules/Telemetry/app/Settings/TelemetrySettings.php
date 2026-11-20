<?php

declare(strict_types=1);

namespace Modules\Telemetry\Settings;

use Spatie\LaravelSettings\Settings;

class TelemetrySettings extends Settings
{
    /** Days of query_logs partitions kept (docs/11 §3). */
    public int $retention_days;

    public static function group(): string
    {
        return 'telemetry';
    }
}
