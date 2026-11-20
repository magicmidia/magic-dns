<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

enum TsigAlgorithm: string
{
    case HmacSha256 = 'hmac-sha256';
    case HmacSha512 = 'hmac-sha512';
}
