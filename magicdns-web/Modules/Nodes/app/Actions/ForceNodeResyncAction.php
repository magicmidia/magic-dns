<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Drivers\Support\DriverConnection;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Jobs\SyncFiltersToDriverJob;
use Modules\Nodes\Models\Node;

/**
 * Native nodes: the gateway LISTENs on magicdns_node_command and relays it over NATS (docs/07 §3).
 * External managed nodes: every linked zone is pushed again (forced, even if marked synced) and filters resent.
 */
final class ForceNodeResyncAction
{
    public function handle(Node $node): void
    {
        if (! $node->isExternal()) {
            DB::select('SELECT pg_notify(?, ?)', [
                'magicdns_node_command',
                json_encode(['node_id' => $node->id, 'command' => 'resync'], JSON_THROW_ON_ERROR),
            ]);
        } elseif ($node->sync_mode === DriverConnection::MANAGED) {
            $node->zoneSyncs()->pluck('zone_id')->each(fn (string $zoneId) => PushZoneToDriverJob::dispatch($node->id, $zoneId, force: true));
            // No-op for drivers without filtering capabilities.
            SyncFiltersToDriverJob::dispatch($node->id);
        }

        activity()->performedOn($node)->log('resync requested');
    }
}
