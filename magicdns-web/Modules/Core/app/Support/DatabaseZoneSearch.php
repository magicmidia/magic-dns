<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;

/**
 * Fallback ZoneSearch until the Zones module binds its own.
 * shortcut: reads Zones' table directly (like Nodes' ZoneLookup); replace with a Zones implementation of the contract.
 */
final class DatabaseZoneSearch implements ZoneSearch
{
    public function search(User $user, string $term, int $limit): array
    {
        return DB::table('zones')
            ->whereLike('zones.name', '%'.addcslashes(strtolower($term), '%_\\').'%')
            ->tap(fn ($query) => TeamAccess::constrainZones($query, $user, Permission::ZonesView, 'zones.id'))
            ->orderByRaw('length(zones.name)')
            ->orderBy('zones.name')
            ->limit($limit)
            ->get(['zones.id', 'zones.name', 'zones.type'])
            ->map(fn (object $zone): array => ['id' => (string) $zone->id, 'name' => (string) $zone->name, 'type' => (string) $zone->type])
            ->values()->all();
    }
}
