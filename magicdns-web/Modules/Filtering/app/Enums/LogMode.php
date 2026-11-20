<?php

declare(strict_types=1);

namespace Modules\Filtering\Enums;

/**
 * Client IP in the query logs of clients matched by the policy (docs/11 §2).
 */
enum LogMode: string
{
    case Full = 'full';
    /** IPv4 /24, IPv6 /48. */
    case Truncate = 'truncate';
    case None = 'none';
}
