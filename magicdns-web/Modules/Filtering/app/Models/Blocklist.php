<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Support\Carbon;
use Modules\Core\Support\Dialect;
use Modules\Filtering\Enums\BlocklistFormat;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name
 * @property string|null $source_url null for `axfr` lists
 * @property string $source url | axfr (docs/16 C37)
 * @property string|null $axfr_server
 * @property string|null $axfr_zone
 * @property string|null $axfr_tsig_key_id
 * @property string|null $action nxdomain | nodata | redirect | log_only; null = the policy's block mode
 * @property BlocklistFormat $format
 * @property bool $enabled
 * @property int $rules_count
 * @property string|null $etag
 * @property string|null $last_modified
 * @property string|null $checksum_sha256
 * @property int $refresh_interval_minutes
 * @property Carbon|null $last_fetched_at
 * @property string|null $last_error
 * @property string|null $catalog_key
 * @property int $priority order of the lists, lower first (M-CFG-SEG): the first list that blocks a name wins
 */
#[Fillable([
    'name', 'source_url', 'format', 'enabled', 'refresh_interval_minutes', 'catalog_key',
    'source', 'axfr_server', 'axfr_zone', 'axfr_tsig_key_id', 'action',
    'rules_count', 'etag', 'last_modified', 'checksum_sha256', 'last_fetched_at', 'last_error', 'priority',
])]
class Blocklist extends Model
{
    use HasUlids, LogsActivity;

    protected static function booted(): void
    {
        // New lists go last.
        static::creating(function (self $list): void {
            $list->priority ??= (int) static::query()->max('priority') + 10;
        });
    }

    /**
     * @return HasOne<BlocklistContent, $this>
     */
    public function content(): HasOne
    {
        return $this->hasOne(BlocklistContent::class);
    }

    /**
     * Enabled lists never fetched or whose refresh interval elapsed.
     *
     * @param  Builder<self>  $query
     */
    public function scopeDue(Builder $query): void
    {
        $query->where('enabled', true)->where(fn (Builder $q) => $q
            ->whereNull('last_fetched_at')
            ->orWhereRaw(match (Dialect::driver($query->getModel()->getConnectionName())) {
                'mysql' => 'DATE_ADD(last_fetched_at, INTERVAL refresh_interval_minutes MINUTE) <= NOW()',
                // Laravel stores 'Y-m-d H:i:s' in the app timezone (UTC), as datetime('now') answers.
                'sqlite' => "datetime(last_fetched_at, '+' || refresh_interval_minutes || ' minutes') <= datetime('now')",
                default => 'last_fetched_at + make_interval(mins => refresh_interval_minutes) <= now()',
            }));
    }

    public function getActivitylogOptions(): LogOptions
    {
        // Fetch bookkeeping (etag, counters, errors) is not an audited change.
        return LogOptions::defaults()->logOnly(['name', 'source_url', 'format', 'enabled', 'refresh_interval_minutes', 'source', 'axfr_server', 'axfr_zone', 'axfr_tsig_key_id', 'action', 'priority'])
            ->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'format' => BlocklistFormat::class,
            'enabled' => 'boolean',
            'rules_count' => 'integer',
            'refresh_interval_minutes' => 'integer',
            'last_fetched_at' => 'datetime',
        ];
    }
}
