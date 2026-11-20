<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use App\Models\User;

/**
 * Zone lookup by name for the Command Palette (docs/14 §5), owned by Zones. Default binding: DatabaseZoneSearch.
 */
interface ZoneSearch
{
    /**
     * Zones the user may view (zones.view, global or team scope) whose name contains $term, case-insensitive.
     *
     * @return list<array{id: string, name: string, type: string}>
     */
    public function search(User $user, string $term, int $limit): array;
}
