<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use NetDNS2\ENUM\Error;
use NetDNS2\Exception as DnsException;
use NetDNS2\Resolver;

/**
 * Test query of the node monitoring (docs/16 C32): any answer counts as alive (NXDOMAIN included); a timeout, a
 * network error, SERVFAIL or REFUSED is a failure. Bound in the container so tests replace it.
 */
class NodeProbe
{
    /**
     * @return string|null the failure, or null when the server answered
     */
    public function query(string $ip, string $name, int $timeoutMs): ?string
    {
        try {
            (new Resolver(['nameservers' => [$ip], 'timeout' => max(0.1, $timeoutMs / 1000), 'retry_count' => 1]))->query($name, 'SOA');

            return null;
        } catch (DnsException $e) {
            return in_array($e->getCode(), [Error::DNS_NXDOMAIN->value, Error::NONE->value], true) ? null : $e->getMessage();
        }
    }
}
