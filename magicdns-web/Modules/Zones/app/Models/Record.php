<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Zones\Enums\RecordType;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $zone_id
 * @property string $name FQDN, lowercase, trailing dot
 * @property RecordType $type
 * @property string $content
 * @property int $ttl
 * @property int|null $priority
 * @property bool $disabled
 */
#[Fillable(['zone_id', 'name', 'type', 'content', 'ttl', 'priority', 'disabled', 'comment'])]
class Record extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return BelongsTo<Zone, $this>
     */
    public function zone(): BelongsTo
    {
        return $this->belongsTo(Zone::class);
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
            'type' => RecordType::class,
            'ttl' => 'integer',
            'priority' => 'integer',
            'disabled' => 'boolean',
        ];
    }
}
