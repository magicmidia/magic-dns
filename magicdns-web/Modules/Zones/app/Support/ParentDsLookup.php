<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use NetDNS2\Exception as DnsException;
use NetDNS2\Resolver;
use NetDNS2\RR\DS;

/**
 * DS set the parent publishes for a zone (docs/16 C35 "aguardar DS no pai"), asked to the host's recursive resolver
 * (a cached answer only delays the KSK retirement). Same net_dns2 resolver as NodeProbe; tests replace it.
 */
class ParentDsLookup
{
    /**
     * @return list<int>|null key tags of the DS records; null when the lookup failed
     */
    public function keyTags(string $zone): ?array
    {
        try {
            $answer = (new Resolver(['timeout' => 3, 'retry_count' => 1]))->query(rtrim($zone, '.'), 'DS')->answer;
        } catch (DnsException) {
            return null;
        }

        return array_values(array_map(fn (DS $rr): int => (int) $rr->keytag, array_filter($answer, fn ($rr): bool => $rr instanceof DS)));
    }
}
