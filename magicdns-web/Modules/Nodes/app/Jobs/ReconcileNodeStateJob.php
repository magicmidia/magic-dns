<?php

declare(strict_types=1);

namespace Modules\Nodes\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Degraded;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Online;

/**
 * Every minute (NodesServiceProvider): heartbeat loss → offline; zone lag > 120 s → degraded; caught up → online.
 * Idempotent: each pass only moves nodes whose current state disagrees with the data.
 */
final class ReconcileNodeStateJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 3;

    public int $backoff = 10;

    public function handle(): void
    {
        // External nodes: PollDriverHealthJob owns online/offline (their heartbeat is the poll itself).
        Node::query()
            ->where('driver_type', DriverManager::NATIVE)
            ->whereState('status', [Online::class, Degraded::class])
            ->where(fn ($q) => $q->whereNull('last_heartbeat_at')->orWhere('last_heartbeat_at', '<', now()->subSeconds(60)))
            ->get()
            ->each(fn (Node $node) => $node->status->transitionTo(Offline::class));

        // shortcut: joins Zones' table directly (no Zones read contract yet).
        $lagging = NodeZoneSync::query()
            ->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->whereColumn('node_zone_sync.synced_serial', '<', 'zones.serial')
            ->where('zones.updated_at', '<', now()->subSeconds(120))
            ->distinct()
            ->pluck('node_zone_sync.node_id');

        Node::query()->whereState('status', Online::class)->whereIn('id', $lagging)->get()
            ->each(fn (Node $node) => $node->status->transitionTo(Degraded::class));

        Node::query()->whereState('status', Degraded::class)->whereNotIn('id', $lagging)->get()
            ->each(fn (Node $node) => $node->status->transitionTo(Online::class));
    }
}
