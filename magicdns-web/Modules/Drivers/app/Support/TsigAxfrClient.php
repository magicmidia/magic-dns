<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use Modules\Core\Contracts\AxfrClient;
use Modules\Drivers\Engines\Bind9\BindDns;
use Modules\Drivers\Engines\Bind9\Tsig;
use NetDNS2\RR;
use RuntimeException;

/**
 * AxfrClient over the BIND driver's TCP/TSIG client (docs/16 C34/C37). Without TSIG the transfer goes unsigned.
 */
final class TsigAxfrClient implements AxfrClient
{
    public function transfer(string $server, int $port, string $zone, ?array $tsig = null, int $timeout = 30): array
    {
        try {
            $dns = new BindDns(
                str_contains($server, ':') && ! str_starts_with($server, '[') ? "[{$server}]" : $server,
                $port,
                $tsig === null ? null : new Tsig(rtrim($tsig['name'], '.'), $tsig['secret'], $tsig['algorithm']),
                $timeout,
            );

            return array_map(fn (RR $rr): string => (string) $rr, $dns->axfr($zone));
        } catch (DriverException $e) {
            throw new RuntimeException($e->getMessage(), 0, $e);
        }
    }
}
