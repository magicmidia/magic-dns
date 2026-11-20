<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\Severity;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * One row per detector, seeded with the defaults of docs/11 §5. Only severity/enabled/threshold values are editable.
 *
 * @property string $id
 * @property IncidentCategory $category
 * @property Severity $severity
 * @property bool $enabled
 * @property array<string, int|float> $thresholds
 */
#[Fillable(['severity', 'enabled', 'thresholds'])]
class AlertRule extends Model
{
    use HasUlids, LogsActivity;

    public function threshold(string $key, int|float $default = 0): int|float
    {
        return $this->thresholds[$key] ?? $default;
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
            'category' => IncidentCategory::class,
            'severity' => Severity::class,
            'enabled' => 'boolean',
            'thresholds' => 'array',
        ];
    }
}
