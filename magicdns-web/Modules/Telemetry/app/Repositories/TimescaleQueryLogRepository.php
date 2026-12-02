<?php

declare(strict_types=1);

namespace Modules\Telemetry\Repositories;

/**
 * query_logs as a TimescaleDB hypertable on the `timescale` connection (docs/16 C9, schema by
 * `magicdns:timescale:install`). Same SQL as the PostgreSQL store; buckets use `time_bucket`.
 */
final class TimescaleQueryLogRepository extends SqlQueryLogRepository
{
    public const string CONNECTION = 'timescale';

    public function __construct()
    {
        parent::__construct(self::CONNECTION);
    }

    protected function bucket(): string
    {
        return "time_bucket(make_interval(secs => ?), logged_at, timestamptz '1970-01-01 00:00:00+00')";
    }
}
