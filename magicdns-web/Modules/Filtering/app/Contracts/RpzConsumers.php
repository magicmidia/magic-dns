<?php

declare(strict_types=1);

namespace Modules\Filtering\Contracts;

/**
 * External nodes that load the bundle as an RPZ zone from magic-dnsd (BIND9/PowerDNS Recursor with
 * `rpz_source_node`, docs/16 C8), implemented by the Nodes module.
 */
interface RpzConsumers
{
    /**
     * IP addresses the magic-dnsd nodes must let transfer the RPZ zone and NOTIFY; empty = RPZ export off.
     *
     * @return list<string>
     */
    public function addresses(): array;
}
