<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;

/**
 * Effective access (docs/06, Onda 8): a global spatie role applies everywhere; a team membership grants its role's
 * scoped permissions (Permission::scoped()) only inside the team's clusters and zones.
 */
final class TeamAccess
{
    /**
     * Cluster and zone ids where the user's teams grant $permission; null = a global role grants it (no restriction).
     *
     * @return array{cluster: list<string>, zone: list<string>}|null
     */
    public static function scopes(User $user, Permission $permission): ?array
    {
        if ($user->checkPermissionTo($permission->value)) {
            return null;
        }

        $scopes = ['cluster' => [], 'zone' => []];
        if (! in_array($permission, Permission::scoped(), true)) {
            return $scopes;
        }

        $rows = DB::table('team_scopes')
            ->join('team_user', 'team_user.team_id', '=', 'team_scopes.team_id')
            ->where('team_user.user_id', $user->getKey())
            ->whereIn('team_user.role', Role::granting($permission))
            ->distinct()
            ->get(['team_scopes.scope_type', 'team_scopes.scope_id']);

        foreach ($rows as $row) {
            $scopes[$row->scope_type === 'cluster' ? 'cluster' : 'zone'][] = (string) $row->scope_id;
        }

        return $scopes;
    }

    /**
     * Scoped permissions granted by at least one team (every team has a scope): coarse checks only — navigation,
     * `can:` route middleware and token abilities. Resource checks go through the policies.
     *
     * @return list<string>
     */
    public static function teamPermissions(User $user): array
    {
        $granted = [];
        foreach (DB::table('team_user')->where('user_id', $user->getKey())->distinct()->pluck('role') as $role) {
            foreach (Role::tryFrom((string) $role)?->permissions() ?? [] as $permission) {
                if (in_array($permission, Permission::scoped(), true)) {
                    $granted[$permission->value] = true;
                }
            }
        }

        return array_keys($granted);
    }

    /**
     * Restricts $column (a zone id) to zones the user may access with $permission: listed directly in a team scope,
     * or reported by a node of a scoped cluster.
     *
     * @param  EloquentBuilder<covariant Model>|Builder  $query
     */
    public static function constrainZones(EloquentBuilder|Builder $query, User $user, Permission $permission, string $column): void
    {
        $scopes = self::scopes($user, $permission);
        if ($scopes === null) {
            return;
        }

        // shortcut: reads Nodes' tables directly (no Nodes read contract yet). Zones have no cluster column: a zone is
        // "published to a cluster" when a node of that cluster reports it (node_zone_sync).
        $viaClusters = DB::table('node_zone_sync')
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->whereIn('nodes.cluster_id', $scopes['cluster'])
            ->select('node_zone_sync.zone_id');

        $query->where(fn ($q) => $q->whereIn($column, $scopes['zone'])->orWhereIn($column, $viaClusters));
    }

    /**
     * Restricts $column (a cluster id) to clusters where the user holds $permission.
     *
     * @param  EloquentBuilder<covariant Model>|Builder  $query
     */
    public static function constrainClusters(EloquentBuilder|Builder $query, User $user, Permission $permission, string $column): void
    {
        $scopes = self::scopes($user, $permission);
        if ($scopes !== null) {
            $query->whereIn($column, $scopes['cluster']);
        }
    }
}
