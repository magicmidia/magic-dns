<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $type
 * @property array<string, mixed> $config encrypted at rest; secrets never leave the server
 * @property bool $enabled
 * @property Carbon|null $last_sync_at
 * @property array{pending_deletions?: list<array{zone_id: string, zone: string|null, requested_at: string}>, cursors?: array<string, string>}|null $info
 * @property string|null $last_error
 */
#[Fillable(['type', 'config', 'enabled', 'last_sync_at', 'info', 'last_error'])]
class Integration extends Model
{
    use HasUlids, LogsActivity;

    public static function ofType(string $type): ?self
    {
        return self::query()->where('type', $type)->first();
    }

    public function getActivitylogOptions(): LogOptions
    {
        // Never the config: it holds credentials.
        return LogOptions::defaults()->logOnly(['type', 'enabled'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    protected function casts(): array
    {
        return ['config' => 'encrypted:array', 'enabled' => 'boolean', 'last_sync_at' => 'datetime', 'info' => 'array'];
    }
}
