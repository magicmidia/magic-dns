<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Zone ↔ cluster delivery rule (docs/16 C2, same as the gateway's B2): a zone without `zone_clusters` rows goes to
 * every node; a restricted one only to nodes of its clusters (a node without cluster gets only unrestricted zones).
 */
final class ZoneTargets
{
    /**
     * Restricts $column (a zone id) to the zones a node of $clusterId receives.
     *
     * @param  EloquentBuilder<covariant Model>|Builder  $query
     */
    public static function forCluster(EloquentBuilder|Builder $query, ?string $clusterId, string $column = 'zones.id'): void
    {
        $query->where(fn ($q) => $q->whereNotIn($column, DB::table('zone_clusters')->select('zone_id'))
            ->when($clusterId !== null, fn ($q) => $q->orWhereIn($column, DB::table('zone_clusters')->where('cluster_id', $clusterId)->select('zone_id'))));
    }

    /**
     * Restricts $column (a node's cluster id) to the nodes that receive $zoneId.
     *
     * @param  EloquentBuilder<covariant Model>|Builder  $query
     */
    public static function nodesOf(EloquentBuilder|Builder $query, string $zoneId, string $column = 'nodes.cluster_id'): void
    {
        $clusters = DB::table('zone_clusters')->where('zone_id', $zoneId)->pluck('cluster_id')->all();
        if ($clusters !== []) {
            $query->whereIn($column, $clusters);
        }
    }
}
