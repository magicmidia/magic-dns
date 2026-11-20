<?php

declare(strict_types=1);

namespace Modules\Nodes\Policies;

use App\Models\User;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;

/**
 * Global role or a team scope on the node's cluster (docs/06, Onda 8). Nodes without cluster: global only.
 */
final class NodePolicy
{
    public function view(User $user, Node $node): bool
    {
        return self::allows($user, $node->cluster_id, Permission::NodesView);
    }

    /**
     * Resync, cache flush, isolate/reactivate, maintenance and delete.
     */
    public function manage(User $user, Node $node): bool
    {
        return self::allows($user, $node->cluster_id, Permission::NodesManage);
    }

    /**
     * Registration token: into a cluster the user manages, or unassigned with the global permission.
     */
    public function register(User $user, ?Cluster $cluster = null): bool
    {
        return self::allows($user, $cluster?->id, Permission::NodesManage);
    }

    public static function allows(User $user, ?string $clusterId, Permission $permission): bool
    {
        $scopes = TeamAccess::scopes($user, $permission);

        return $scopes === null || ($clusterId !== null && in_array($clusterId, $scopes['cluster'], true));
    }
}
