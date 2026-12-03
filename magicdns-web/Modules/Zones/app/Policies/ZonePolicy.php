<?php

declare(strict_types=1);

namespace Modules\Zones\Policies;

use App\Models\User;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;

/**
 * Global role or a team scope covering the zone (docs/06, Onda 8). Records are authorized through their zone.
 */
final class ZonePolicy
{
    public function view(User $user, Zone $zone): bool
    {
        return self::allows($user, $zone, Permission::ZonesView);
    }

    /**
     * New zones belong to no scope yet: creating one needs the global permission.
     */
    public function create(User $user): bool
    {
        return TeamAccess::unrestricted($user, Permission::ZonesManage);
    }

    /**
     * SOA, destinations, DNSSEC, transfer and delete.
     */
    public function update(User $user, Zone $zone): bool
    {
        return $zone->type !== ZoneType::Catalog && self::allows($user, $zone, Permission::ZonesManage);
    }

    public function delete(User $user, Zone $zone): bool
    {
        return $zone->type !== ZoneType::Catalog && self::allows($user, $zone, Permission::ZonesManage);
    }

    /**
     * The catalog zone (docs/16 C7) is compiled, never edited by hand.
     */
    public function manageRecords(User $user, Zone $zone): bool
    {
        return $zone->type !== ZoneType::Catalog && self::allows($user, $zone, Permission::RecordsManage);
    }

    private static function allows(User $user, Zone $zone, Permission $permission): bool
    {
        return TeamAccess::unrestricted($user, $permission)
            || Zone::query()->whereKey($zone->getKey())->visibleTo($user, $permission)->exists();
    }
}
