<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * Record types editable in Onda 1. SOA is derived from the zone and never stored as a record.
 */
enum RecordType: string
{
    case A = 'A';
    case AAAA = 'AAAA';
    case CNAME = 'CNAME';
    case NS = 'NS';
    case MX = 'MX';
    case TXT = 'TXT';

    public function hasHostnameTarget(): bool
    {
        return in_array($this, [self::CNAME, self::NS, self::MX], true);
    }

    public function requiresPriority(): bool
    {
        return $this === self::MX;
    }
}
