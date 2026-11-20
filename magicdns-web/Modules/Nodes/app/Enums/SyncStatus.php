<?php

declare(strict_types=1);

namespace Modules\Nodes\Enums;

/**
 * Recomputed from every heartbeat (not a transition graph), hence an enum rather than model-states.
 */
enum SyncStatus: string
{
    case Pending = 'pending';
    case Syncing = 'syncing';
    case Synced = 'synced';
    case Failed = 'failed';
}
