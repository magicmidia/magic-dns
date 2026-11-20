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
    /** Query logs, Overview and incidents (read). */
    case TelemetryView = 'telemetry.view';
    /** Ack/resolve/comment incidents and their quick actions. */
    case IncidentsManage = 'incidents.manage';
    /** Notification channels and alert rules. */
    case NotificationsManage = 'notifications.manage';
    /** TSIG keys and TLS certificates (Admin only, docs/12). */
    case SecurityManage = 'security.manage';
    case UsersManage = 'users.manage';
    case SettingsManage = 'settings.manage';
}
