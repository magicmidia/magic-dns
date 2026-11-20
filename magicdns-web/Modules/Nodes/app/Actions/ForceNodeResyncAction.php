<?php

declare(strict_types=1);

namespace Modules\Nodes\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Nodes\Models\Node;

/**
 * The gateway LISTENs on magicdns_node_command and relays it over NATS (docs/07 §3).
 */
final class ForceNodeResyncAction
{
    public function handle(Node $node): void
    {
        DB::select('SELECT pg_notify(?, ?)', [
            'magicdns_node_command',
            json_encode(['node_id' => $node->id, 'command' => 'resync'], JSON_THROW_ON_ERROR),
        ]);

        activity()->performedOn($node)->log('resync requested');
    }
}
