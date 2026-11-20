<?php

declare(strict_types=1);

namespace Modules\Filtering\Data;

use Modules\Filtering\Enums\RuleAction;
use Modules\Filtering\Enums\RuleType;
use Spatie\LaravelData\Attributes\Validation\Exists;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Rule input; pattern syntax per type is checked by FilterValidator. `policy_id` null = global rule.
 */
class RuleData extends Data
{
    public function __construct(
        public RuleAction $action,
        public RuleType $match_type,
        #[Max(512)]
        public string $pattern,
        #[Exists('filter_policies', 'id')]
        public ?string $policy_id = null,
        #[Max(255)]
        public ?string $comment = null,
        public bool $enabled = true,
    ) {}
}
