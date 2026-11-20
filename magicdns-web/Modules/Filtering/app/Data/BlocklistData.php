<?php

declare(strict_types=1);

namespace Modules\Filtering\Data;

use Modules\Filtering\Enums\BlocklistFormat;
use Spatie\LaravelData\Attributes\Validation\Between;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Blocklist input. URL scheme check lives in FilterValidator.
 */
class BlocklistData extends Data
{
    public function __construct(
        #[Max(120)]
        public string $name,
        #[Max(512)]
        public string $source_url,
        public BlocklistFormat $format,
        public bool $enabled = true,
        #[Between(30, 10080)]
        public int $refresh_interval_minutes = 720,
    ) {}
}
