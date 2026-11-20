<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Spatie\LaravelData\Attributes\Validation\Between;
use Spatie\LaravelData\Attributes\Validation\Email;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * SOA timers in seconds (RFC 1035 §3.3.13); upper bound per RFC 2181 §8.
 */
class SoaData extends Data
{
    public function __construct(
        #[Max(253)]
        public string $soa_primary_ns,
        #[Email, Max(255)]
        public string $soa_admin_email,
        #[Between(1, 2147483647)]
        public int $soa_refresh,
        #[Between(1, 2147483647)]
        public int $soa_retry,
        #[Between(1, 2147483647)]
        public int $soa_expire,
        #[Between(0, 2147483647)]
        public int $soa_minimum,
    ) {}
}
