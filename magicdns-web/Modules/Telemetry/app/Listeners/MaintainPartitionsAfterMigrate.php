<?php

declare(strict_types=1);

namespace Modules\Telemetry\Listeners;

use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Support\Facades\Schema;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;

/**
 * Partitions for today exist right after the first migrate, without waiting for the daily schedule.
 */
final class MaintainPartitionsAfterMigrate
{
    public function handle(MigrationsEnded $event): void
    {
        if ($event->method === 'up' && Schema::hasTable('query_logs')) {
            MaintainQueryLogPartitionsJob::dispatchSync();
        }
    }
}
