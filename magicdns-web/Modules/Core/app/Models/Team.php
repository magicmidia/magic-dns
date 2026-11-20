<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use App\Models\User;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * A team: members with a role (admin|operator|viewer) that applies only inside its scopes (docs/06, Onda 8).
 *
 * @property string $id
 * @property string $name
 * @property string|null $description
 */
#[Fillable(['name', 'description'])]
class Team extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return BelongsToMany<User, $this>
     */
    public function users(): BelongsToMany
    {
        return $this->belongsToMany(User::class)->withPivot('role');
    }

    /**
     * @return HasMany<TeamScope, $this>
     */
    public function teamScopes(): HasMany
    {
        return $this->hasMany(TeamScope::class);
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }
}
