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
    /** Audit trail (Auditor role, docs/16 C27); users.manage no longer implies it. */
    case AuditView = 'audit.view';
    case SettingsManage = 'settings.manage';
    /** System logs of the panel, gateway and nodes (docs/16 C24). */
    case LogsSystemView = 'logs.system.view';

    /**
     * Permissions a team membership can grant inside its cluster/zone scopes (docs/06, Onda 8); the rest is global-only.
     *
     * @return list<self>
     */
    public static function scoped(): array
    {
        return [self::ZonesView, self::ZonesManage, self::RecordsManage, self::NodesView, self::NodesManage];
    }

    /**
     * Permissions narrowed by a user's own zone scope and by an API token's zone list (docs/16 C27, C28).
     *
     * @return list<self>
     */
    public static function zoneLimited(): array
    {
        return [self::ZonesView, self::ZonesManage, self::RecordsManage];
    }
}
