<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

/**
 * Outcome of a write. `ok: false` = the engine refused it for good (no retry); transport/HTTP errors throw DriverException.
 */
class SyncResult extends Data
{
    /**
     * @param  array{ds?: list<string>}  $details  e.g. `ds` from enableDnssec (shown on the node page)
     */
    public function __construct(
        public bool $ok,
        public string $message = '',
        public ?int $serial = null,
        public int $changes = 0,
        public array $details = [],
    ) {}
}
