<?php

declare(strict_types=1);

namespace Modules\Telemetry\Listeners;

use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Support\Facades\Schema;
use Modules\Core\Support\Dialect;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;

/**
 * Partitions for today exist right after the first migrate, without waiting for the daily schedule (PostgreSQL only:
 * MySQL/SQLite keep query_logs as a plain table, docs/16 §8.2).
 */
final class MaintainPartitionsAfterMigrate
{
    public function handle(MigrationsEnded $event): void
    {
        if ($event->method === 'up' && Dialect::isPgsql() && Schema::hasTable('query_logs')) {
            MaintainQueryLogPartitionsJob::dispatchSync();
        }
    }
}
