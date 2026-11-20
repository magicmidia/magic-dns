<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * Authenticated denial of existence. NSEC3 is fixed by RFC 9276: SHA-1, 0 iterations, no salt, no opt-out.
 */
enum DnssecDenial: string
{
    case Nsec3 = 'nsec3';
    case Nsec = 'nsec';
}
