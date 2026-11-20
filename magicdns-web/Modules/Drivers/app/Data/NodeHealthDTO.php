<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

class NodeHealthDTO extends Data
{
    /**
     * @param  array<string, scalar|null>  $details  engine-specific counters (display only)
     */
    public function __construct(
        public bool $online,
        public ?string $version = null,
        public ?int $uptime_s = null,
        public ?float $qps = null,
        public ?int $cache_entries = null,
        public array $details = [],
    ) {}
}
