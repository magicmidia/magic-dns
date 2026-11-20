<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

enum DnssecKeyRole: string
{
    case Ksk = 'ksk';
    case Zsk = 'zsk';

    /**
     * DNSKEY flags: 257 = Zone Key + Secure Entry Point, 256 = Zone Key.
     */
    public function flags(): int
    {
        return $this === self::Ksk ? 257 : 256;
    }
}
