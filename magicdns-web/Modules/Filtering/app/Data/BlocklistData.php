<?php

declare(strict_types=1);

namespace Modules\Filtering\Data;

use Modules\Filtering\Enums\BlocklistFormat;
use Spatie\LaravelData\Attributes\Validation\Between;
use Spatie\LaravelData\Attributes\Validation\In;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Blocklist input. URL scheme check lives in FilterValidator. docs/16 C37: `source = axfr` reads an RPZ zone by AXFR
 * (`axfr_server`, `axfr_zone`, optional `axfr_tsig_key_id`; the format is then `rpz`); `action` overrides the block
 * mode of the policies for this list's entries (null = policy).
 */
class BlocklistData extends Data
{
    public function __construct(
        #[Max(120)]
        public string $name,
        #[Max(512)]
        public ?string $source_url = null,
        public BlocklistFormat $format = BlocklistFormat::Domains,
        public bool $enabled = true,
        #[Between(30, 10080)]
        public int $refresh_interval_minutes = 720,
        #[In(['url', 'axfr'])]
        public string $source = 'url',
        #[Max(255)]
        public ?string $axfr_server = null,
        #[Max(255)]
        public ?string $axfr_zone = null,
        #[Max(26)]
        public ?string $axfr_tsig_key_id = null,
        #[In(['nxdomain', 'nodata', 'redirect', 'log_only'])]
        public ?string $action = null,
    ) {}
}
