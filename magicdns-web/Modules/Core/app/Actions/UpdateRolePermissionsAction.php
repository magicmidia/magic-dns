<?php

declare(strict_types=1);

namespace Modules\Core\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Role as RoleModel;

/**
 * Edits one row of the role × permission matrix (docs/16 C27); `admin` is immutable. Audited with old → new.
 */
final class UpdateRolePermissionsAction
{
    /**
     * @param  list<Permission>  $permissions
     */
    public function handle(Role $role, array $permissions): void
    {
        if (! $role->editable()) {
            throw ValidationException::withMessages(['role' => __('The administrator role cannot be changed.')]);
        }

        $model = RoleModel::query()->where('name', $role->value)->firstOrFail();
        $old = $model->permissions->pluck('name')->sort()->values()->all();
        $new = collect($permissions)->map(fn (Permission $p): string => $p->value)->unique()->sort()->values()->all();

        if ($old === $new) {
            return;
        }

        $model->syncPermissions($new);
        activity()->performedOn($model)->withProperties(['role' => $role->value, 'old' => $old, 'new' => $new])->log('role permissions changed');
    }
}
