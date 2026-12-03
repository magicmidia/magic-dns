<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Modules\Zones\Enums\ZoneType;
use Spatie\LaravelData\Attributes\Validation\In;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * SOA inputs are required for native zones only; forward uses `forwarders`, stub and slave use `masters` (docs/09);
 * slave zones may name a TSIG key (`tsig_key_id`, docs/12 §4). `view` = ULID or name (default view when omitted, docs/14 §1).
 * Format checks live in CreateZoneAction / DestinationValidator. docs/16: `master` = native with transfer (requires
 * `transfer_allow`), `tsig_key` (ULID or name; slave: towards the masters, native: required for AXFR), `dnssec`,
 * `cluster_ids` ([] = every cluster) and `in_catalog`. Mock items (C26/C34/C35): `template` (ULID or name of a record
 * template), `publish_mode` (auto|manual; default from ZoneDefaultsSettings), `critical`, `visibility`
 * (external|internal); `dnssec` null = DnssecSettings::sign_new_zones for external zones.
 */
class ZoneData extends Data
{
    /**
     * @param  array<int, mixed>|null  $forwarders
     * @param  array<int, mixed>|null  $masters
     * @param  array<int, mixed>|null  $transfer_allow
     * @param  array<int, mixed>|null  $cluster_ids
     */
    public function __construct(
        #[Max(253)]
        public string $name,
        #[Max(253)]
        public ?string $soa_primary_ns = null,
        #[Max(255)]
        public ?string $soa_admin_email = null,
        public ZoneType $type = ZoneType::Native,
        public ?array $forwarders = null,
        public ?array $masters = null,
        #[Max(26)]
        public ?string $tsig_key_id = null,
        #[Max(80)]
        public ?string $view = null,
        public ?array $transfer_allow = null,
        #[Max(255)]
        public ?string $tsig_key = null,
        public ?bool $dnssec = null,
        public ?array $cluster_ids = null,
        public bool $in_catalog = true,
        #[Max(120)]
        public ?string $template = null,
        #[In(['auto', 'manual'])]
        public ?string $publish_mode = null,
        public bool $critical = false,
        #[In(['external', 'internal'])]
        public string $visibility = 'external',
    ) {}
}
