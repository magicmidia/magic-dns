<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Carbon;
use Modules\Nodes\States\NodeState;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;
use Spatie\ModelStates\HasStates;

/**
 * @property string $id
 * @property string $name
 * @property string|null $cluster_id
 * @property NodeState $status
 * @property string|null $version
 * @property Carbon|null $last_heartbeat_at
 */
#[Fillable([
    'cluster_id', 'name', 'role', 'driver_type', 'sync_mode', 'endpoint', 'ipv4', 'ipv6',
    'credentials_encrypted', 'capabilities', 'status', 'version', 'last_heartbeat_at',
])]
class Node extends Model
{
    use HasStates, HasUlids, LogsActivity;

    /** Node names double as the certificate's SAN DNS, so they must be hostname-shaped. */
    public const string NAME_PATTERN = '/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/';

    /**
     * @return BelongsTo<Cluster, $this>
     */
    public function cluster(): BelongsTo
    {
        return $this->belongsTo(Cluster::class);
    }

    /**
     * @return HasMany<NodeZoneSync, $this>
     */
    public function zoneSyncs(): HasMany
    {
        return $this->hasMany(NodeZoneSync::class);
    }

    public function getActivitylogOptions(): LogOptions
    {
        // Heartbeat columns (version, last_heartbeat_at) change every few seconds: not audited.
        return LogOptions::defaults()->logOnly(['name', 'cluster_id', 'role', 'status'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'status' => NodeState::class,
            'credentials_encrypted' => 'encrypted:array',
            'capabilities' => 'array',
            'last_heartbeat_at' => 'datetime',
        ];
    }
}
