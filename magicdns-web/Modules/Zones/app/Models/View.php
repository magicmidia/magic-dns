<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * Split-horizon view (docs/03 §2.1). Onda 1 only uses the "default" view.
 */
#[Fillable(['name', 'match_cidrs', 'priority'])]
class View extends Model
{
    use HasUlids;

    public const DEFAULT = 'default';

    public const UPDATED_AT = null;

    public static function default(): self
    {
        return self::query()->firstOrCreate(['name' => self::DEFAULT]);
    }

    /**
     * @return HasMany<Zone, $this>
     */
    public function zones(): HasMany
    {
        return $this->hasMany(Zone::class);
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['match_cidrs' => 'array'];
    }
}
