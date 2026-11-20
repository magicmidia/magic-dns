<?php

declare(strict_types=1);

namespace Modules\Filtering\Enums;

/**
 * Block answer (docs/10 §1.4).
 */
enum BlockMode: string
{
    case ZeroIp = 'zero_ip';
    case Nxdomain = 'nxdomain';
    case Refused = 'refused';
    case CustomIp = 'custom_ip';
}
