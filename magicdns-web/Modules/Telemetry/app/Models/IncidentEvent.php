<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Modules\Telemetry\Enums\IncidentEventType;

/**
 * @property string $id
 * @property string $incident_id
 * @property IncidentEventType $type
 * @property string|null $user_id
 * @property string|null $message
 * @property Carbon $created_at
 */
#[Fillable(['incident_id', 'type', 'user_id', 'message'])]
class IncidentEvent extends Model
{
    use HasUlids;

    public const ?string UPDATED_AT = null;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['type' => IncidentEventType::class];
    }
}
