<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;

/**
 * DS published by external engines that sign a linked zone themselves (PowerDNS Auth, docs/13 §3), for the zone
 * page. Implemented by Nodes (`node_zone_sync.details.ds`).
 */
interface ExternalZoneDs
{
    /**
     * Per node the user may view, the DS records its engine publishes for the zone (nodes without DS left out).
     *
     * @return list<array{node: string, ds: list<string>}>
     */
    public function forZone(string $zoneId, User $user): array;
}
