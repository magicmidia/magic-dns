<?php

declare(strict_types=1);

namespace Modules\Filtering\Data;

use Modules\Filtering\Enums\BlockMode;
use Modules\Filtering\Enums\LogMode;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Policy input; targets, IPs, services, lists and schedule are checked/normalized by FilterValidator.
 * Lists are nullable: an empty list from the form must not trip the inferred `required` rule.
 */
class PolicyData extends Data
{
    /**
     * @param  array<int, mixed>|null  $target_cidrs_v4
     * @param  array<int, mixed>|null  $target_cidrs_v6
     * @param  array<int, mixed>|null  $target_macs
     * @param  array<int, mixed>|null  $target_client_ids
     * @param  array<int, mixed>|null  $blocked_services
     * @param  array<int, mixed>|null  $blocklist_ids
     * @param  array<string, mixed>|null  $schedule  {timezone, days: {mon: [["08:00","18:00"]], …}}
     */
    public function __construct(
        #[Max(120)]
        public string $name,
        public ?array $target_cidrs_v4 = [],
        public ?array $target_cidrs_v6 = [],
        public ?array $target_macs = [],
        public ?array $target_client_ids = [],
        public BlockMode $block_mode = BlockMode::ZeroIp,
        #[Max(45)]
        public ?string $custom_block_ipv4 = null,
        #[Max(45)]
        public ?string $custom_block_ipv6 = null,
        public bool $safe_search_enabled = false,
        public ?array $blocked_services = [],
        public ?array $blocklist_ids = [],
        public ?array $schedule = null,
        public bool $enabled = true,
        public ?int $priority = null,
        public LogMode $log_mode = LogMode::Full,
    ) {}
}
