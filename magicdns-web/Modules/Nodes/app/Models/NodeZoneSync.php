<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use Modules\Nodes\Enums\SyncStatus;

/**
 * One row per (node, zone): what the node last reported vs. the master serial.
 *
 * @property string $zone_id
 * @property int $synced_serial
 * @property SyncStatus $status
 * @property int|null $lag_ms
 * @property Carbon|null $synced_at
 * @property string|null $last_error
 * @property array{ds?: list<string>, warnings?: list<string>}|null $details external engines (docs/13 §3, §6)
 */
#[Fillable(['node_id', 'zone_id', 'synced_serial', 'status', 'lag_ms', 'retry_count', 'last_error', 'synced_at', 'details'])]
class NodeZoneSync extends Model
{
    use HasUlids;

    public const ?string CREATED_AT = null;

    protected $table = 'node_zone_sync';

    /**
     * @return BelongsTo<Node, $this>
     */
    public function node(): BelongsTo
    {
        return $this->belongsTo(Node::class);
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'status' => SyncStatus::class,
            'synced_serial' => 'integer',
            'synced_at' => 'datetime',
            'details' => 'array',
        ];
    }
}
