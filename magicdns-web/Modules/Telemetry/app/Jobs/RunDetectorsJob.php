<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Telemetry\Actions\RunDetectorsAction;

/**
 * Every minute (TelemetryServiceProvider). Unique: two passes never race on the same fingerprints.
 */
final class RunDetectorsJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $uniqueFor = 120;

    public function handle(RunDetectorsAction $detect): void
    {
        $detect->handle();
    }
}
