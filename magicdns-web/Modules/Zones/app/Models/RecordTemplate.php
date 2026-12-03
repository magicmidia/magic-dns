<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Str;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Record template (docs/16 C26): records applied to a new native zone; `{zone}` is replaced by the zone name and
 * owners are relative (`@` = apex) unless absolute.
 *
 * @property string $id
 * @property string $name
 * @property string|null $description
 * @property list<array{name: string, type: string, content: string, ttl?: int|null, priority?: int|null}> $records
 */
#[Fillable(['name', 'description', 'records'])]
class RecordTemplate extends Model
{
    use HasUlids, LogsActivity;

    public static function findByKey(string $key): ?self
    {
        return Str::isUlid($key) ? self::query()->find(strtolower($key)) : self::query()->where('name', $key)->first();
    }

    /**
     * Records with `{zone}` replaced.
     *
     * @return list<array{name: string, type: string, content: string, ttl?: int|null, priority?: int|null}>
     */
    public function expand(string $zone): array
    {
        return array_map(fn (array $r): array => [
            ...$r,
            'name' => str_replace('{zone}', $zone, (string) $r['name']),
            'content' => str_replace('{zone}', $zone, (string) $r['content']),
        ], $this->records);
    }

    /**
     * Zones created from this template (usage count).
     *
     * @return HasMany<Zone, $this>
     */
    public function zones(): HasMany
    {
        return $this->hasMany(Zone::class);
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
        return ['records' => 'array'];
    }
}
