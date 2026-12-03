<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

use Illuminate\Support\Collection;
use Modules\Core\Models\Permission as PermissionModel;
use Spatie\Permission\PermissionRegistrar;

enum Role: string
{
    case Admin = 'admin';
    case Operator = 'operator';
    /** Gestor de zona (docs/16 C27): zones and records; as a team role, only inside the team's scopes. */
    case ZoneManager = 'zone_manager';
    case Auditor = 'auditor';
    case Viewer = 'viewer';

    /**
     * Initial matrix, applied by CoreDatabaseSeeder to new roles and to permissions created later. The effective
     * matrix lives in the database and is edited on the Users page (`admin` always holds everything).
     *
     * @return list<Permission>
     */
    public function defaults(): array
    {
        return match ($this) {
            self::Admin => Permission::cases(),
            self::Operator => [
                Permission::ZonesView, Permission::ZonesManage, Permission::RecordsManage,
                Permission::NodesView, Permission::NodesManage,
                Permission::FilteringView, Permission::FilteringManage,
                Permission::TelemetryView, Permission::IncidentsManage, Permission::LogsSystemView,
            ],
            self::ZoneManager => [Permission::ZonesView, Permission::ZonesManage, Permission::RecordsManage, Permission::TelemetryView],
            self::Auditor => [Permission::ZonesView, Permission::NodesView, Permission::FilteringView, Permission::TelemetryView, Permission::AuditView, Permission::LogsSystemView],
            self::Viewer => [Permission::ZonesView, Permission::NodesView, Permission::FilteringView, Permission::TelemetryView],
        };
    }

    public function editable(): bool
    {
        return $this !== self::Admin;
    }

    /**
     * Effective permissions of this role (database matrix, through spatie's permission cache).
     *
     * @return list<Permission>
     */
    public function permissions(): array
    {
        /** @var Collection<int, PermissionModel> $all */
        $all = app(PermissionRegistrar::class)->getPermissions();

        return array_values(array_filter(array_map(
            fn (PermissionModel $p): ?Permission => $p->roles->contains('name', $this->value) ? Permission::tryFrom($p->name) : null,
            $all->all(),
        )));
    }

    /**
     * Role values whose permission set includes $permission.
     *
     * @return list<string>
     */
    public static function granting(Permission $permission): array
    {
        return array_values(array_map(
            fn (self $role): string => $role->value,
            array_filter(self::cases(), fn (self $role): bool => in_array($permission, $role->permissions(), true)),
        ));
    }
}
