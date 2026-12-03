<?php

declare(strict_types=1);

namespace Modules\Nodes\Policies;

use App\Models\User;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Nodes\Models\Cluster;

/**
 * Teams scoped to a cluster see and operate its nodes (NodePolicy); creating, editing or deleting clusters stays global
 * (docs/06, Onda 8; docs/16 C2).
 */
final class ClusterPolicy
{
    public function view(User $user, Cluster $cluster): bool
    {
        $scopes = TeamAccess::scopes($user, Permission::NodesView);

        return $scopes === null || in_array($cluster->id, $scopes['cluster'], true);
    }

    public function create(User $user): bool
    {
        return $user->checkPermissionTo(Permission::NodesManage->value);
    }

    public function update(User $user, Cluster $cluster): bool
    {
        return $user->checkPermissionTo(Permission::NodesManage->value);
    }

    public function delete(User $user, Cluster $cluster): bool
    {
        return $user->checkPermissionTo(Permission::NodesManage->value);
    }
}
