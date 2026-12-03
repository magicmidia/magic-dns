<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Core\Actions\UpdateRolePermissionsAction;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Role as RoleModel;

/**
 * Users & Access → Permissions tab (docs/16 C27, M-ADMIN): role × permission matrix.
 */
final class RoleController
{
    public function update(Role $role, Request $request, UpdateRolePermissionsAction $update): RedirectResponse
    {
        $validated = $request->validate([
            'permissions' => ['present', 'array'],
            'permissions.*' => ['string', Rule::enum(Permission::class)],
        ]);

        $update->handle($role, array_map(Permission::from(...), $validated['permissions']));

        return back()->with('success', __('Permissions saved.'));
    }

    /**
     * Props of the Users page: one row per role, `editable` false for admin.
     *
     * @return array{roleMatrix: list<array{name: string, permissions: list<string>, users_count: int, editable: bool}>, permissionsCatalog: list<string>}
     */
    public static function props(): array
    {
        $counts = RoleModel::query()->withCount('users')->pluck('users_count', 'name');

        return [
            'roleMatrix' => array_map(fn (Role $role): array => [
                'name' => $role->value,
                'permissions' => array_map(fn (Permission $p): string => $p->value, $role->permissions()),
                'users_count' => (int) ($counts[$role->value] ?? 0),
                'editable' => $role->editable(),
            ], Role::cases()),
            'permissionsCatalog' => array_column(Permission::cases(), 'value'),
        ];
    }
}
