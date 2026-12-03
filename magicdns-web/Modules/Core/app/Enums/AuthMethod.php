<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

/**
 * How an account signs in (docs/16 C21/C27): `token_only` accounts only call the API.
 */
enum AuthMethod: string
{
    case Password = 'password';
    case Sso = 'sso';
    case TokenOnly = 'token_only';
}
