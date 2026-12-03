<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * One section of the node configuration at one scope (docs/16 C6): global (scope_id ''), cluster or node.
 *
 * @property string $id
 * @property string $scope_type global | cluster | node
 * @property string $scope_id
 * @property string $section
 * @property array<string, mixed> $config
 * @property string|null $updated_by
 */
#[Fillable(['scope_type', 'scope_id', 'section', 'config', 'updated_by'])]
class NodeSetting extends Model
{
    use HasUlids, LogsActivity;

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['scope_type', 'scope_id', 'section', 'config'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['config' => 'array'];
    }
}
