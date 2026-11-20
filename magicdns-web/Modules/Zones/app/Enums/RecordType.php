<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

/**
 * Editable record types (docs/14 §3 for the content formats). SOA is derived from the zone and never stored as a
 * record. ALIAS is flattened by the node (A/AAAA of the target), never answered as such.
 */
enum RecordType: string
{
    case A = 'A';
    case AAAA = 'AAAA';
    case CNAME = 'CNAME';
    case NS = 'NS';
    case MX = 'MX';
    case TXT = 'TXT';
    case SRV = 'SRV';
    case CAA = 'CAA';
    case PTR = 'PTR';
    case NAPTR = 'NAPTR';
    case DS = 'DS';
    case DNSKEY = 'DNSKEY';
    case TLSA = 'TLSA';
    case SSHFP = 'SSHFP';
    case SVCB = 'SVCB';
    case HTTPS = 'HTTPS';
    case ALIAS = 'ALIAS';

    /**
     * `priority` column: MX preference and SRV priority only.
     */
    public function requiresPriority(): bool
    {
        return $this === self::MX || $this === self::SRV;
    }

    public function isAddress(): bool
    {
        return $this === self::A || $this === self::AAAA;
    }
}
