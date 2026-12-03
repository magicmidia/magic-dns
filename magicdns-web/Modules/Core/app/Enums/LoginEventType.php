<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

/**
 * Rows of login_events (docs/16 C22, "Acessos ao painel").
 */
enum LoginEventType: string
{
    case Login = 'login';
    case TwoFactor = 'two_factor';
    case Failed = 'failed';
    case Lockout = 'lockout';
    case Logout = 'logout';
    case Export = 'export';
    case Sso = 'sso';
}
