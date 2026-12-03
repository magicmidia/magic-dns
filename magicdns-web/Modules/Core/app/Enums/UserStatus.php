<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

/**
 * Account state (docs/16 C27). `invited` accounts accept a 72 h link; `suspended` ones cannot sign in.
 */
enum UserStatus: string
{
    case Active = 'active';
    case Invited = 'invited';
    case Suspended = 'suspended';
}
