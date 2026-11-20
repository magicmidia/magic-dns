<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Modules\Core\Enums\ScopeType;

/**
 * @property string $id
 * @property string $team_id
 * @property ScopeType $scope_type
 * @property string $scope_id
 */
#[Fillable(['team_id', 'scope_type', 'scope_id'])]
class TeamScope extends Model
{
    use HasUlids;

    public $timestamps = false;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['scope_type' => ScopeType::class];
    }
}
