<?php

declare(strict_types=1);

namespace Modules\Filtering\Enums;

/**
 * Pattern matching (docs/10 §1.3).
 */
enum RuleType: string
{
    case Exact = 'exact';
    case Wildcard = 'wildcard';
    case Regex = 'regex';
}
