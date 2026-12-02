<?php

declare(strict_types=1);

namespace Modules\Zones\Data;

use Spatie\LaravelData\Attributes\Validation\Between;
use Spatie\LaravelData\Attributes\Validation\Max;
use Spatie\LaravelData\Data;

/**
 * Split-horizon view input (docs/14 §1). CIDR syntax is checked in UpsertViewAction.
 */
class ViewData extends Data
{
    /**
     * @param  array<int, mixed>|null  $match_cidrs  null = none (forms drop empty arrays)
     */
    public function __construct(
        #[Max(80)]
        public string $name,
        public ?array $match_cidrs = null,
        #[Between(0, 65535)]
        public int $priority = 100,
        /** docs/16 C4: false = isolated view (no fallback to the default view); ignored on "default". */
        public bool $inherit_default = true,
    ) {}
}
