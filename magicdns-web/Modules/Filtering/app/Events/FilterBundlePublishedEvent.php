<?php

declare(strict_types=1);

namespace Modules\Filtering\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Raised after commit when CompileFilterBundleAction stores a new bundle revision (external drivers resync).
 */
final class FilterBundlePublishedEvent
{
    use Dispatchable;

    public function __construct(public readonly int $revision) {}
}
