<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

enum Role: string
{
    case Admin = 'admin';
    case Operator = 'operator';
    case Viewer = 'viewer';

    /**
     * @return list<Permission>
     */
    public function permissions(): array
    {
        return match ($this) {
            self::Admin => Permission::cases(),
            self::Operator => [
                Permission::ZonesView, Permission::ZonesManage, Permission::RecordsManage,
                Permission::NodesView, Permission::NodesManage,
                Permission::FilteringView, Permission::FilteringManage,
                Permission::TelemetryView, Permission::IncidentsManage,
            ],
            self::Viewer => [Permission::ZonesView, Permission::NodesView, Permission::FilteringView, Permission::TelemetryView],
        };
    }
}
