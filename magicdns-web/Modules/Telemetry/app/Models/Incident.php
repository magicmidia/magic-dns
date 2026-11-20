<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\States\IncidentState;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;
use Spatie\ModelStates\HasStates;

/**
 * @property string $id
 * @property string|null $node_id
 * @property string|null $zone_id
 * @property Severity $severity
 * @property IncidentCategory $category
 * @property string $title
 * @property string|null $details
 * @property string|null $trace_logs
 * @property IncidentState $status
 * @property string $fingerprint
 * @property int $occurrences
 * @property string|null $ack_by
 * @property Carbon|null $ack_at
 * @property Carbon|null $resolved_at
 * @property Carbon $last_seen_at
 * @property Carbon $created_at
 */
#[Fillable([
    'node_id', 'zone_id', 'severity', 'category', 'title', 'details', 'trace_logs', 'status', 'fingerprint',
    'occurrences', 'ack_by', 'ack_at', 'resolved_at', 'last_seen_at',
])]
class Incident extends Model
{
    use HasStates, HasUlids, LogsActivity;

    /**
     * @return HasMany<IncidentEvent, $this>
     */
    public function events(): HasMany
    {
        return $this->hasMany(IncidentEvent::class)->orderBy('created_at')->orderBy('id');
    }

    /**
     * Adds `node_name` / `zone_name` (one query for a whole list).
     *
     * shortcut: subselects on Nodes'/Zones' tables (no read contracts yet).
     *
     * @param  Builder<Incident>  $query
     */
    #[Scope]
    protected function withNames(Builder $query): void
    {
        $query->addSelect([
            'incidents.*',
            'node_name' => DB::table('nodes')->select('name')->whereColumn('nodes.id', 'incidents.node_id'),
            'zone_name' => DB::table('zones')->select('name')->whereColumn('zones.id', 'incidents.zone_id'),
        ]);
    }

    public function record(IncidentEventType $type, ?string $message = null, ?string $userId = null): IncidentEvent
    {
        return $this->events()->create(['type' => $type, 'message' => $message, 'user_id' => $userId]);
    }

    public function getActivitylogOptions(): LogOptions
    {
        // Detector bookkeeping (last_seen_at, occurrences) changes every minute: not audited.
        // `status` compared raw: state objects never compare equal, which logged open → open on every bookkeeping update.
        return LogOptions::defaults()->logOnly(['status', 'severity'])->useAttributeRawValues(['status'])
            ->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'severity' => Severity::class,
            'category' => IncidentCategory::class,
            'status' => IncidentState::class,
            'occurrences' => 'integer',
            'ack_at' => 'datetime',
            'resolved_at' => 'datetime',
            'last_seen_at' => 'datetime',
        ];
    }
}
