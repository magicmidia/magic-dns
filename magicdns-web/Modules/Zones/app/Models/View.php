<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use App\Models\User;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\UsePolicy;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Str;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\Dialect;
use Modules\Core\Support\TeamAccess;
use Modules\Zones\Policies\ViewPolicy;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Split-horizon view (docs/14 §1): clients matching `match_cidrs` (lowest `priority` first, then name) get this
 * view's zones. "default" has no CIDRs and is always evaluated last.
 *
 * @property string $id
 * @property string $name
 * @property list<string> $match_cidrs
 * @property int $priority
 * @property bool $inherit_default false = isolated: a client of this view never falls back to the default view (docs/16 C4)
 */
#[Fillable(['name', 'match_cidrs', 'priority', 'inherit_default'])]
#[UsePolicy(ViewPolicy::class)]
class View extends Model
{
    use HasUlids, LogsActivity;

    public const DEFAULT = 'default';

    public const UPDATED_AT = null;

    /**
     * withCount()/loadCount() spec: zones of the view that $user may see (a team scope never reveals other zones).
     *
     * @return array{zones: callable(Builder<Zone>): void}
     */
    public static function visibleZonesCount(User $user): array
    {
        return ['zones' => fn (Builder $query) => TeamAccess::constrainZones($query, $user, Permission::ZonesView, 'zones.id')];
    }

    protected static function booted(): void
    {
        // PostgreSQL: the `views_changed` trigger NOTIFYs on commit; other dialects queue the change for the gateway poll.
        $queue = function (): void {
            if (! Dialect::isPgsql()) {
                Dialect::notify('magicdns_views_changed', []);
            }
        };
        static::saved($queue);
        static::deleted($queue);
    }

    public static function default(): self
    {
        return self::query()->firstOrCreate(['name' => self::DEFAULT]);
    }

    /**
     * ULID or name (case-insensitive); null when unknown.
     */
    public static function findByKey(string $key): ?self
    {
        return (Str::isUlid($key) ? self::query()->find(strtolower($key)) : null)
            ?? self::query()->where('name', strtolower(trim($key)))->first();
    }

    public function isDefault(): bool
    {
        return $this->name === self::DEFAULT;
    }

    /**
     * `{view}` accepts the ULID or the name.
     *
     * @param  mixed  $value
     * @param  string|null  $field
     */
    public function resolveRouteBinding($value, $field = null): ?Model
    {
        return $field !== null ? parent::resolveRouteBinding($value, $field) : self::findByKey((string) $value);
    }

    /**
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
        return ['match_cidrs' => 'array', 'priority' => 'integer', 'inherit_default' => 'boolean'];
    }
}
