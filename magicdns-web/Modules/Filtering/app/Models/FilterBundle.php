<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

/**
 * Compiled bundle (docs/10 §3); the highest revision is what gw_v1_filter_bundle serves.
 *
 * @property string $id
 * @property int $revision
 * @property array<string, mixed> $bundle
 */
#[Fillable(['revision', 'bundle'])]
class FilterBundle extends Model
{
    use HasUlids;

    public const UPDATED_AT = null;

    public static function current(): ?self
    {
        return self::query()->orderByDesc('revision')->first();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['revision' => 'integer', 'bundle' => 'array'];
    }
}
