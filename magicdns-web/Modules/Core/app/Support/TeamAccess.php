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
use Modules\Core\Models\PersonalAccessToken;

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
        $global = $user->checkPermissionTo($permission->value);
        // Direct zone scopes (docs/16 C27): the global role only applies inside the user's own zones.
        $ownZones = $global && $user->restrict_zones && in_array($permission, Permission::zoneLimited(), true)
            ? DB::table('user_zone_scopes')->where('user_id', $user->getKey())->pluck('zone_id')->map(fn ($id): string => (string) $id)->all()
            : null;
        if ($global && $ownZones === null) {
            return null;
        }

        $scopes = ['cluster' => [], 'zone' => $ownZones ?? []];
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
     * Restricts $column (a zone id) to zones the user may access with $permission (docs/16 C2): listed directly in a
     * team scope, or bound to a non-empty set of clusters all inside the team's clusters. A zone of "every cluster"
     * needs a zone scope or a global role.
     *
     * @param  EloquentBuilder<covariant Model>|Builder  $query
     */
    public static function constrainZones(EloquentBuilder|Builder $query, User $user, Permission $permission, string $column): void
    {
        $tokenZones = in_array($permission, Permission::zoneLimited(), true) ? self::tokenZones($user) : null;
        if ($tokenZones !== null) {
            $query->whereIn($column, $tokenZones);
        }

        $scopes = self::scopes($user, $permission);
        if ($scopes === null) {
            return;
        }

        // shortcut: reads Zones' zone_clusters directly (no Zones read contract yet).
        $viaClusters = DB::table('zone_clusters')
            ->select('zone_id')
            ->whereNotIn('zone_id', DB::table('zone_clusters')->whereNotIn('cluster_id', $scopes['cluster'])->select('zone_id'));

        $query->where(fn ($q) => $q->whereIn($column, $scopes['zone'])->when($scopes['cluster'] !== [], fn ($q) => $q->orWhereIn($column, $viaClusters)));
    }

    /**
     * Zone ids the current API token is limited to (docs/16 C28); null = no token limit (or a session request).
     *
     * @return list<string>|null
     */
    public static function tokenZones(User $user): ?array
    {
        $token = $user->currentAccessToken();

        return $token instanceof PersonalAccessToken ? $token->zone_ids : null;
    }

    /**
     * $permission applies everywhere: a global role with no direct zone scope and no token zone limit.
     */
    public static function unrestricted(User $user, Permission $permission): bool
    {
        return self::scopes($user, $permission) === null
            && (! in_array($permission, Permission::zoneLimited(), true) || self::tokenZones($user) === null);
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
