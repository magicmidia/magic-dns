<?php

declare(strict_types=1);

namespace Modules\Drivers\Data;

use Spatie\LaravelData\Data;

class ConnectionTestResult extends Data
{
    public function __construct(
        public bool $ok,
        public ?string $version,
        public string $message,
        public ?int $latency_ms = null,
    ) {}
}
