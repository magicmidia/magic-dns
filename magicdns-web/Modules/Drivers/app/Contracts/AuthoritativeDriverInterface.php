<?php

declare(strict_types=1);

namespace Modules\Drivers\Contracts;

use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverException;

/**
 * Engines that receive native zones linked to the node (capability `zones`, or `rewrites` for AdGuard/Pi-hole, which
 * map A/AAAA/CNAME of the zone to their local records). Writes must be idempotent: pushZone converges the server to
 * the DTO (diff), deleteZone of a missing zone is a success.
 */
interface AuthoritativeDriverInterface extends DnsEngineDriverInterface
{
    /** @throws DriverException */
    public function pushZone(ZoneDTO $zone): SyncResult;

    /** @throws DriverException */
    public function deleteZone(string $zoneName): SyncResult;

    /**
     * Zones existing on the server, mapped to MagicDNS records (capability `import_zones`).
     *
     * @return list<ImportedZoneDTO>
     *
     * @throws DriverException
     */
    public function pullZones(): array;

    /**
     * Signs the zone on the server (capability `dnssec`); `details.ds` lists the DS records to publish.
     *
     * @param  array<string, mixed>  $options
     *
     * @throws DriverException
     */
    public function enableDnssec(string $zoneName, array $options = []): SyncResult;
}
