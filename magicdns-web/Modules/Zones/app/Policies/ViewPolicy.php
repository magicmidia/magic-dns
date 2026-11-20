<?php

declare(strict_types=1);

namespace Modules\Zones\Policies;

use App\Models\User;
use Modules\Core\Enums\Permission;

/**
 * Views are global (they route every client of every zone): changing them needs the GLOBAL `zones.manage`, never a
 * team scope (docs/14 §1). Reads stay with `zones.view`.
 */
final class ViewPolicy
{
    public function manage(User $user): bool
    {
        return $user->checkPermissionTo(Permission::ZonesManage->value);
    }
}
