<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Carbon\CarbonInterface;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Nodes\Enums\SyncStatus;
use Modules\Nodes\Events\NodeHeartbeatRecordedEvent;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Online;
use Modules\Nodes\States\Pending;
use Modules\Zones\Support\ZoneTargets;

final class RecordHeartbeatAction
{
    private const int MAX_LAG_MS = 2_147_483_647;

    /**
     * Degraded is left to ReconcileNodeStateJob (lag-based), so a heartbeat only revives pending/offline nodes.
     * `$extra` = optional fields of newer daemons (docs/16 §2.7): metrics, alerts, config_revision, filter_revision,
     * filter_warnings. Absent keys leave the columns alone (older daemons stay accepted).
     *
     * @param  list<array{zone_id: string, serial: int}>  $zones  serials the node currently serves
     * @param  array{recursion_enabled: bool, entries: int, hits: int, misses: int}|null  $cache  null clears stats (daemon without cache)
     * @param  array{metrics?: array<string, mixed>|null, alerts?: list<array{kind: string, severity: string, subject: string, message: string, since_unix: int}>, config_revision?: int, filter_revision?: int, filter_warnings?: list<string>}  $extra
     */
    public function handle(Node $node, string $version, array $zones, ?array $cache = null, array $extra = []): Node
    {
        $previousAlerts = $node->alerts ?? [];
        $now = now();
        $reported = array_column($zones, 'serial', 'zone_id');
        $synced = $behind = [];
        $existing = NodeZoneSync::query()->where('node_id', $node->id)->get(['zone_id', 'synced_serial', 'status'])->keyBy('zone_id');

        // shortcut: reads Zones' table directly (no Zones read contract yet); move behind one when Zones exposes it.
        // shortcut: still O(zones) reads + in-memory compare per heartbeat; push changed-serial deltas from the node if zone counts grow large.
        // docs/16 C2: only the zones delivered to the node's cluster get sync rows.
        foreach (DB::table('zones')->tap(fn ($q) => ZoneTargets::forCluster($q, $node->cluster_id))->get(['id', 'serial', 'updated_at']) as $zone) {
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

        $columns = array_filter([
            'metrics' => $extra['metrics'] ?? null,
            'alerts' => array_key_exists('alerts', $extra) ? $extra['alerts'] : null,
            'applied_config_revision' => $extra['config_revision'] ?? null,
            'filter_revision' => $extra['filter_revision'] ?? null,
            'filter_warnings' => array_key_exists('filter_warnings', $extra) ? $extra['filter_warnings'] : null,
        ], fn (mixed $value): bool => $value !== null);

        DB::transaction(function () use ($node, $version, $cache, $now, $synced, $behind, $columns): void {
            $node->update(['version' => $version, 'last_heartbeat_at' => $now, 'cache_stats' => $cache, ...$columns]);
            $this->sample($node, $now);
            if ($node->status instanceof Pending || $node->status instanceof Offline) {
                $node->status->transitionTo(Online::class);
            }

            $key = ['node_id', 'zone_id'];
            NodeZoneSync::query()->upsert($synced, $key, ['synced_serial', 'status', 'lag_ms', 'synced_at']);
            NodeZoneSync::query()->upsert($behind, $key, ['synced_serial', 'status', 'lag_ms']);
        });

        if (array_key_exists('alerts', $extra)) {
            event(new NodeHeartbeatRecordedEvent($node->id, $node->name, $extra['alerts'], $previousAlerts));
        }

        return $node;
    }

    /**
     * One row per node and 5-minute bucket (last heartbeat of the bucket wins): availability and trends over 30 days.
     */
    private function sample(Node $node, CarbonInterface $now): void
    {
        $metrics = $node->metrics ?? [];
        $bucket = Carbon::createFromTimestampUTC(intdiv($now->getTimestamp(), 300) * 300);

        DB::table('node_health_samples')->upsert([[
            'id' => strtolower((string) Str::ulid()),
            'node_id' => $node->id,
            'bucket' => $bucket,
            'online' => true,
            'qps' => (float) ($metrics['qps'] ?? 0),
            'latency_p99_us' => isset($metrics['latency_p99_us']) ? (int) $metrics['latency_p99_us'] : null,
            'cpu_percent' => isset($metrics['cpu_percent']) ? (float) $metrics['cpu_percent'] : null,
            'rss_bytes' => isset($metrics['rss_bytes']) ? (int) $metrics['rss_bytes'] : null,
        ]], ['node_id', 'bucket'], ['online', 'qps', 'latency_p99_us', 'cpu_percent', 'rss_bytes']);
    }
}
