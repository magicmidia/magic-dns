<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Carbon;
use Modules\Zones\Enums\ZoneType;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name FQDN, lowercase, trailing dot
 * @property int $serial
 * @property ZoneType $type
 */
#[Fillable([
    'view_id', 'name', 'type', 'serial', 'soa_primary_ns', 'soa_admin_email',
    'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum',
])]
class Zone extends Model
{
    use HasUlids, LogsActivity;

    /**
     * Next SOA serial in YYYYMMDDnn form, always strictly greater than the current one.
     */
    public function nextSerial(?Carbon $now = null): int
    {
        $base = (int) ($now ?? now())->format('Ymd') * 100;

        return max($this->serial + 1, $base);
    }

    /**
     * @return BelongsTo<View, $this>
     */
    public function view(): BelongsTo
    {
        return $this->belongsTo(View::class);
    }

    /**
     * @return HasMany<Record, $this>
     */
    public function records(): HasMany
    {
        return $this->hasMany(Record::class);
    }

    /**
     * @return HasMany<ZoneRevision, $this>
     */
    public function revisions(): HasMany
    {
        return $this->hasMany(ZoneRevision::class);
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'type' => ZoneType::class,
            'serial' => 'integer',
            'dnssec_enabled' => 'boolean',
            'forwarders' => 'array',
            'masters' => 'array',
            'metadata' => 'array',
        ];
    }
}
