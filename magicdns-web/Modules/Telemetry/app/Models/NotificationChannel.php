<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Modules\Telemetry\Enums\ChannelType;
use Modules\Telemetry\Enums\Severity;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string $name
 * @property ChannelType $type
 * @property array<string, string> $config encrypted at rest
 * @property array{quiet_hours?: array{start: string, end: string}|null, group_by_incident?: bool, auto_resolve?: bool}|null $options
 * @property Severity $min_severity
 * @property bool $enabled
 */
#[Fillable(['name', 'type', 'config', 'min_severity', 'enabled', 'options'])]
class NotificationChannel extends Model
{
    use HasUlids, LogsActivity;

    public function getActivitylogOptions(): LogOptions
    {
        // Never the config: it holds tokens and secrets.
        return LogOptions::defaults()->logOnly(['name', 'type', 'min_severity', 'enabled', 'options'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'type' => ChannelType::class,
            'config' => 'encrypted:array',
            'min_severity' => Severity::class,
            'enabled' => 'boolean',
            'options' => 'array',
        ];
    }
}
