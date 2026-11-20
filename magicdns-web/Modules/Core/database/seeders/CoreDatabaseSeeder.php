<?php

declare(strict_types=1);

namespace Modules\Core\Database\Seeders;

use Illuminate\Database\Seeder;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Permission as PermissionModel;
use Modules\Core\Models\Role as RoleModel;
use Spatie\Permission\PermissionRegistrar;

/**
 * Idempotent: syncs roles and permissions with the enums.
 */
class CoreDatabaseSeeder extends Seeder
{
    public function run(): void
    {
        app(PermissionRegistrar::class)->forgetCachedPermissions();

        foreach (Permission::cases() as $permission) {
            PermissionModel::findOrCreate($permission->value);
        }

        foreach (Role::cases() as $role) {
            RoleModel::findOrCreate($role->value)
                ->syncPermissions(array_map(fn (Permission $p): string => $p->value, $role->permissions()));
        }
    }
}
