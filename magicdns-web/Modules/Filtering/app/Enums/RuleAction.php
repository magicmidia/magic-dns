<?php

declare(strict_types=1);

namespace Modules\Filtering\Enums;

enum RuleAction: string
{
    case Allow = 'allow';
    case Deny = 'deny';
}
