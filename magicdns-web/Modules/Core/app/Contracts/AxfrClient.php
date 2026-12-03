<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use RuntimeException;

/**
 * AXFR from an arbitrary server, optionally signed with TSIG (implemented by Drivers on its RFC 5936 client), for
 * zone import (Zones, docs/16 C34) and RPZ blocklists (Filtering, docs/16 C37).
 */
interface AxfrClient
{
    /**
     * Records of the transfer in presentation form, one RR per line (absolute owners), TSIG RRs left out.
     *
     * @param  array{name: string, algorithm: string, secret: string}|null  $tsig  secret = raw key bytes
     * @return list<string>
     *
     * @throws RuntimeException connection, refusal or TSIG failure (message safe to show)
     */
    public function transfer(string $server, int $port, string $zone, ?array $tsig = null, int $timeout = 30): array;
}
