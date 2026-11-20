<?php

declare(strict_types=1);

namespace Modules\Drivers\Contracts;

use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverException;

/**
 * Engines that receive forward/stub zones linked to the node (capability `forward_zones`). Idempotent like
 * AuthoritativeDriverInterface.
 */
interface ForwardingDriverInterface extends DnsEngineDriverInterface
{
    /** @throws DriverException */
    public function pushForwardZone(ZoneDTO $zone): SyncResult;

    /** @throws DriverException */
    public function deleteForwardZone(string $zoneName): SyncResult;
}
