<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

class ZoneData extends Data
{
    public function __construct(
        #[Max(253)]
        public string $name,
        #[Max(253)]
        public string $soa_primary_ns,
        #[Max(255)]
        public string $soa_admin_email,
    ) {}
}
