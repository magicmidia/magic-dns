<?php

declare(strict_types=1);

namespace Modules\Nodes\Policies;

use App\Models\User;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Models\Cluster;

/**
 * Teams scoped to a cluster see and operate its nodes (NodePolicy); creating or deleting clusters stays global (docs/06, Onda 8).
 */
final class ClusterPolicy
{
    public function create(User $user): bool
    {
        return $user->checkPermissionTo(Permission::NodesManage->value);
    }

    public function delete(User $user, Cluster $cluster): bool
    {
        return $user->checkPermissionTo(Permission::NodesManage->value);
    }
}
