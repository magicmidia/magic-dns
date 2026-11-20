<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use App\Models\User;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Zones\Models\Zone;

/**
 * Command Palette zone lookup (docs/14 §5): only zones the user may view (global role or team scope).
 */
final class ZoneNameSearch implements ZoneSearch
{
    public function search(User $user, string $term, int $limit): array
    {
        return Zone::query()->visibleTo($user)
            ->whereLike('name', '%'.addcslashes(strtolower($term), '%_\\').'%')
            ->orderByRaw('length(name)')
            ->orderBy('name')
            ->limit($limit)
            ->get(['id', 'name', 'type'])
            ->map(fn (Zone $zone): array => ['id' => $zone->id, 'name' => $zone->name, 'type' => $zone->type->value])
            ->values()->all();
    }
}
