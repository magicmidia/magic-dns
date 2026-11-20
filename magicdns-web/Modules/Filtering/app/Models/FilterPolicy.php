<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Modules\Filtering\Enums\BlockMode;
use Modules\Filtering\Enums\LogMode;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name
 * @property int $priority
 * @property list<string> $target_cidrs_v4
 * @property list<string> $target_cidrs_v6
 * @property list<string> $target_macs
 * @property list<string> $target_client_ids
 * @property BlockMode $block_mode
 * @property string|null $custom_block_ipv4
 * @property string|null $custom_block_ipv6
 * @property bool $safe_search_enabled
 * @property list<string> $blocked_services
 * @property list<string> $blocklist_ids
 * @property array{timezone: string, days: array<string, list<array{0: string, 1: string}>>}|null $schedule local terms
 * @property bool $enabled
 * @property LogMode $log_mode
 */
#[Fillable([
    'name', 'priority', 'target_cidrs_v4', 'target_cidrs_v6', 'target_macs', 'target_client_ids', 'block_mode', 'custom_block_ipv4',
    'custom_block_ipv6', 'safe_search_enabled', 'blocked_services', 'blocklist_ids', 'schedule', 'enabled', 'log_mode',
])]
class FilterPolicy extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return HasMany<FilterRule, $this>
     */
    public function rules(): HasMany
    {
        return $this->hasMany(FilterRule::class, 'policy_id');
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
            'priority' => 'integer',
            'target_cidrs_v4' => 'array',
            'target_cidrs_v6' => 'array',
            'target_macs' => 'array',
            'target_client_ids' => 'array',
            'block_mode' => BlockMode::class,
            'safe_search_enabled' => 'boolean',
            'blocked_services' => 'array',
            'blocklist_ids' => 'array',
            'schedule' => 'array',
            'enabled' => 'boolean',
            'log_mode' => LogMode::class,
        ];
    }
}
