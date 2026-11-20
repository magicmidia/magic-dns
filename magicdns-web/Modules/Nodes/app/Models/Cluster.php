<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use App\Models\User;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\UsePolicy;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Nodes\Policies\ClusterPolicy;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name
 */
#[Fillable(['name', 'description', 'default_ttl', 'anycast_ipv4', 'anycast_ipv6'])]
#[UsePolicy(ClusterPolicy::class)]
class Cluster extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return HasMany<Node, $this>
     */
    public function nodes(): HasMany
    {
        return $this->hasMany(Node::class);
    }

    /**
     * Clusters where the user holds $permission (all with a global role).
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function visibleTo(Builder $query, User $user, Permission $permission = Permission::NodesView): void
    {
        TeamAccess::constrainClusters($query, $user, $permission, 'clusters.id');
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }
}
