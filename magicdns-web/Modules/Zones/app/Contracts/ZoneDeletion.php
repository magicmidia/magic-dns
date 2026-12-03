<?php

declare(strict_types=1);

namespace Modules\Zones\Contracts;

use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;

/**
 * Zone deletion on behalf of a user, for other modules (integration deletion confirmations, docs/16 C29).
 */
interface ZoneDeletion
{
    /**
     * @throws AuthorizationException the user may not delete this zone
     */
    public function delete(string $zoneId, User $actor): void;

    public function name(string $zoneId): ?string;
}
