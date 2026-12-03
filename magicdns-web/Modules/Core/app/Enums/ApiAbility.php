<?php

declare(strict_types=1);

namespace Modules\Core\Enums;

use App\Models\User;

/**
 * Sanctum token abilities of the public API v1 and the RBAC permission each one requires (docs/08).
 */
enum ApiAbility: string
{
    case ZonesRead = 'zones:read';
    case ZonesWrite = 'zones:write';
    case RecordsWrite = 'records:write';
    case NodesRead = 'nodes:read';
    case NodesWrite = 'nodes:write';
    case FilteringRead = 'filtering:read';
    case FilteringWrite = 'filtering:write';
    case LogsRead = 'logs:read';
    case IncidentsRead = 'incidents:read';
    case IncidentsWrite = 'incidents:write';
    case SecurityRead = 'security:read';
    case SecurityWrite = 'security:write';
    case AuditRead = 'audit:read';
    /** Own API tokens (docs/08 "Gestão de tokens"; Terraform/Ansible): no permission, only the account's own tokens. */
    case TokensManage = 'tokens:manage';

    public function permission(): ?Permission
    {
        return match ($this) {
            self::LogsRead, self::IncidentsRead => Permission::TelemetryView,
            self::IncidentsWrite => Permission::IncidentsManage,
            self::ZonesRead => Permission::ZonesView,
            self::ZonesWrite => Permission::ZonesManage,
            self::RecordsWrite => Permission::RecordsManage,
            self::NodesRead => Permission::NodesView,
            self::NodesWrite => Permission::NodesManage,
            self::FilteringRead => Permission::FilteringView,
            self::FilteringWrite => Permission::FilteringManage,
            self::SecurityRead, self::SecurityWrite => Permission::SecurityManage,
            self::AuditRead => Permission::AuditView,
            self::TokensManage => null,
        };
    }

    /**
     * Route middleware requiring both the token ability and the token owner's permission.
     *
     * @return list<string>
     */
    public function middleware(): array
    {
        $permission = $this->permission();

        return $permission === null ? ['abilities:'.$this->value] : ['abilities:'.$this->value, 'can:'.$permission->value];
    }

    /**
     * Abilities a user may put on a token: only those backed by a permission they hold.
     *
     * @return list<string>
     */
    public static function grantableTo(User $user): array
    {
        return array_values(array_map(
            fn (self $ability): string => $ability->value,
            array_filter(self::cases(), fn (self $ability): bool => $ability->permission() === null || $user->can($ability->permission()->value)),
        ));
    }
}
