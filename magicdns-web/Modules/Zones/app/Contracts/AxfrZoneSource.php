<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

use Illuminate\Validation\ValidationException;

/**
 * A zone read by AXFR as BIND text, signed with a MagicDNS TSIG key when given (docs/16 C37 RPZ blocklists).
 */
interface AxfrZoneSource
{
    /**
     * @param  string  $server  host, host:port, IPv6 or [IPv6]:port (port 53 by default)
     * @param  string|null  $tsigKey  TSIG key ULID or name
     * @return string `$ORIGIN <zone>` then one RR per line
     *
     * @throws ValidationException invalid input, unknown key or failed transfer (message safe to show)
     */
    public function fetch(string $server, string $zone, ?string $tsigKey = null): string;
}
