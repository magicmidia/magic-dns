<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

/**
 * Application permissions. Roles map to these in RolesAndPermissionsSeeder.
 */
enum Permission: string
{
    case ZonesView = 'zones.view';
    case ZonesManage = 'zones.manage';
    case RecordsManage = 'records.manage';
    case NodesView = 'nodes.view';
    case NodesManage = 'nodes.manage';
    case FilteringView = 'filtering.view';
    case FilteringManage = 'filtering.manage';
    case UsersManage = 'users.manage';
    case SettingsManage = 'settings.manage';
}
