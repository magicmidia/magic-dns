<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use App\Models\User;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Drivers\Support\DriverManager;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;

/**
 * Zone ↔ cluster binding (docs/16 C2): [] = every cluster. A change publishes a revision whose NOTIFY carries the
 * clusters that lost the zone, and drops the sync rows of the nodes that left the target.
 */
final readonly class UpdateZoneClustersAction
{
    public function __construct(private PublishZoneAction $publish) {}

    /**
     * Ids normalized, deduplicated and checked (unknown cluster, team scope). Shared with CreateZoneAction.
     *
     * @return list<string>
     *
     * @throws ValidationException
     */
    public static function validated(mixed $clusterIds, ?User $actor): array
    {
        $ids = array_values(array_unique(array_map(fn (mixed $id): string => strtolower(trim(is_scalar($id) ? (string) $id : '')), is_array($clusterIds) ? $clusterIds : [])));
        // shortcut: reads Nodes' clusters table directly (no Nodes read contract yet), like TeamAccess.
        $known = DB::table('clusters')->whereIn('id', $ids)->pluck('id')->map(strval(...))->all();

        $errors = [];
        foreach ($ids as $i => $id) {
            if (! in_array($id, $known, true)) {
                $errors["cluster_ids.{$i}"] = __('Unknown cluster.');
            }
        }

        // A team member may only narrow the zone inside its own clusters, never widen it to "every cluster".
        $scopes = $actor === null ? null : TeamAccess::scopes($actor, Permission::ZonesManage);
        if ($scopes !== null && ($ids === [] || array_diff($ids, $scopes['cluster']) !== [])) {
            $errors['cluster_ids'] = __('Choose only clusters of your teams.');
        }

        if ($errors !== []) {
            throw ValidationException::withMessages($errors);
        }

        return $ids;
    }

    /**
     * @param  list<string>  $clusterIds  already validated
     */
    public function handle(Zone $zone, array $clusterIds, ?string $actorId = null): Zone
    {
        return DB::transaction(function () use ($zone, $clusterIds, $actorId): Zone {
            $removed = $this->apply($zone, $clusterIds);
            if ($removed !== null) {
                $this->publish->handle($zone, $actorId, $removed);
            }

            return $zone->refresh();
        });
    }

    /**
     * Writes the binding without publishing (callers publish once, UpdateZoneAction batches it with other fields).
     *
     * @param  list<string>  $clusterIds  already validated
     * @return list<string>|null clusters that lost the zone; null = binding unchanged
     */
    public function apply(Zone $zone, array $clusterIds): ?array
    {
        if ($zone->type === ZoneType::Catalog) {
            throw ValidationException::withMessages(['cluster_ids' => __('The catalog zone is managed automatically.')]);
        }

        $before = $zone->clusterIds();
        sort($clusterIds);
        if ($before === $clusterIds) {
            return null;
        }

        $outside = $this->outsideTarget($zone, $clusterIds)->get(['nodes.id', 'nodes.name', 'nodes.driver_type']);
        $external = $outside->where('driver_type', '!=', DriverManager::NATIVE)->pluck('name')->sort();
        if ($external->isNotEmpty()) {
            throw ValidationException::withMessages(['cluster_ids' => __('Linked external nodes outside these clusters: :nodes', ['nodes' => $external->implode(', ')])]);
        }

        DB::table('zone_clusters')->where('zone_id', $zone->id)->delete();
        DB::table('zone_clusters')->insert(array_map(fn (string $id): array => ['zone_id' => $zone->id, 'cluster_id' => $id], $clusterIds));
        // shortcut: deletes Nodes' sync rows directly (no Nodes write contract yet), like TeamAccess reads them.
        DB::table('node_zone_sync')->where('zone_id', $zone->id)->whereIn('node_id', $outside->pluck('id'))->delete();
        activity()->performedOn($zone)->withProperties(['old' => ['cluster_ids' => $before], 'attributes' => ['cluster_ids' => $clusterIds]])->log('clusters changed');

        // Shrinking: every cluster that received the zone before and no longer does.
        return $clusterIds === [] ? [] : array_values(array_diff(
            $before !== [] ? $before : DB::table('clusters')->pluck('id')->map(strval(...))->all(),
            $clusterIds,
        ));
    }

    /**
     * Nodes holding the zone whose cluster is outside $clusterIds ([] = none: every node is a target).
     *
     * @param  list<string>  $clusterIds
     */
    private function outsideTarget(Zone $zone, array $clusterIds): Builder
    {
        return DB::table('node_zone_sync')
            ->join('nodes', 'nodes.id', '=', 'node_zone_sync.node_id')
            ->where('node_zone_sync.zone_id', $zone->id)
            ->when($clusterIds === [], fn ($q) => $q->whereRaw('1 = 0'))
            ->when($clusterIds !== [], fn ($q) => $q->where(fn ($q) => $q->whereNull('nodes.cluster_id')->orWhereNotIn('nodes.cluster_id', $clusterIds)));
    }
}
