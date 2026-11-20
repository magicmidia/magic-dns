<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Modules\Filtering\Enums\RuleAction;
use Modules\Filtering\Enums\RuleType;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * @property string $id
 * @property string|null $policy_id null = global rule
 * @property RuleAction $action
 * @property RuleType $match_type
 * @property string $pattern
 * @property string|null $comment
 * @property bool $enabled
 */
#[Fillable(['policy_id', 'action', 'match_type', 'pattern', 'comment', 'enabled'])]
class FilterRule extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return BelongsTo<FilterPolicy, $this>
     */
    public function policy(): BelongsTo
    {
        return $this->belongsTo(FilterPolicy::class, 'policy_id');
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
            'action' => RuleAction::class,
            'match_type' => RuleType::class,
            'enabled' => 'boolean',
        ];
    }
}
