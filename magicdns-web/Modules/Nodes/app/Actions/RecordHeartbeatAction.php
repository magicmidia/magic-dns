<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Online;
use Modules\Nodes\States\Pending;

final class RecordHeartbeatAction
{
    private const int MAX_LAG_MS = 2_147_483_647;

    /**
     * Degraded is left to ReconcileNodeStateJob (lag-based), so a heartbeat only revives pending/offline nodes.
     *
     * @param  list<array{zone_id: string, serial: int}>  $zones  serials the node currently serves
     * @param  array{recursion_enabled: bool, entries: int, hits: int, misses: int}|null  $cache  null clears stats (daemon without cache)
     */
    public function handle(Node $node, string $version, array $zones, ?array $cache = null): Node
    {
        $now = now();
        $reported = array_column($zones, 'serial', 'zone_id');
        $synced = $behind = [];
        $existing = NodeZoneSync::query()->where('node_id', $node->id)->get(['zone_id', 'synced_serial', 'status'])->keyBy('zone_id');

        // shortcut: reads Zones' table directly (no Zones read contract yet); move behind one when Zones exposes it.
        // shortcut: still O(zones) reads + in-memory compare per heartbeat; push changed-serial deltas from the node if zone counts grow large.
        foreach (DB::table('zones')->get(['id', 'serial', 'updated_at']) as $zone) {
            $serial = (int) ($reported[$zone->id] ?? 0);
            $isSynced = $serial === (int) $zone->serial;
            $current = $existing->get($zone->id);

            // Unchanged synced rows are skipped; behind rows are always rewritten so lag_ms keeps advancing.
            if ($isSynced && $current?->synced_serial === $serial && $current->status === SyncStatus::Synced) {
                continue;
            }

            $row = ['id' => (string) Str::ulid(), 'node_id' => $node->id, 'zone_id' => $zone->id, 'synced_serial' => $serial];

            if ($isSynced) {
                $synced[] = $row + ['status' => SyncStatus::Synced->value, 'lag_ms' => 0, 'synced_at' => $now];
            } else {
                // Approximation: time since the master serial last moved.
                $lag = (int) min(self::MAX_LAG_MS, max(0, Carbon::parse($zone->updated_at)->diffInMilliseconds($now)));
                $behind[] = $row + ['status' => SyncStatus::Syncing->value, 'lag_ms' => $lag];
            }
        }

        DB::transaction(function () use ($node, $version, $cache, $now, $synced, $behind): void {
            $node->update(['version' => $version, 'last_heartbeat_at' => $now, 'cache_stats' => $cache]);
            if ($node->status instanceof Pending || $node->status instanceof Offline) {
                $node->status->transitionTo(Online::class);
            }

            $key = ['node_id', 'zone_id'];
            NodeZoneSync::query()->upsert($synced, $key, ['synced_serial', 'status', 'lag_ms', 'synced_at']);
            NodeZoneSync::query()->upsert($behind, $key, ['synced_serial', 'status', 'lag_ms']);
        });

        return $node;
    }
}
