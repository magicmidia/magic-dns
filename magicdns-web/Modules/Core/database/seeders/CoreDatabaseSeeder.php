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
 * Idempotent, and never undoes an edited matrix (docs/16 C27): a new role gets its defaults, an existing role only
 * gains the defaults among permissions created in this run; `admin` always holds every permission.
 */
class CoreDatabaseSeeder extends Seeder
{
    public function run(): void
    {
        app(PermissionRegistrar::class)->forgetCachedPermissions();

        $created = [];
        foreach (Permission::cases() as $permission) {
            if (PermissionModel::findOrCreate($permission->value)->wasRecentlyCreated) {
                $created[] = $permission;
            }
        }

        foreach (Role::cases() as $role) {
            $model = RoleModel::findOrCreate($role->value);
            $names = fn (array $permissions): array => array_map(fn (Permission $p): string => $p->value, $permissions);

            if ($role === Role::Admin || $model->wasRecentlyCreated) {
                $model->syncPermissions($names($role->defaults()));
            } else {
                $model->givePermissionTo($names(array_filter($role->defaults(), fn (Permission $p): bool => in_array($p, $created, true))));
            }
        }

        app(PermissionRegistrar::class)->forgetCachedPermissions();
    }
}
