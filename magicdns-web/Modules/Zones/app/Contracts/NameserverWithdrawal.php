<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

/**
 * NS records pointing at a failing server, taken out of the zones and put back (docs/16 C32, node monitoring).
 * Each change publishes the zone at once, also on zones that publish manually.
 */
interface NameserverWithdrawal
{
    /**
     * Removes every native-zone NS record whose target is $host, except the last NS of its owner name.
     *
     * @return list<array{zone_id: string, name: string, content: string, ttl: int}> what was removed (to restore)
     */
    public function withdraw(string $host): array;

    /**
     * Puts back records returned by withdraw() (skips zones gone or records already present).
     *
     * @param  list<array{zone_id: string, name: string, content: string, ttl: int}>  $records
     */
    public function restore(array $records): void;
}
