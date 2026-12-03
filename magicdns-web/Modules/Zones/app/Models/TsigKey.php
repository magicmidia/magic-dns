<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Modules\Zones\Enums\TsigAlgorithm;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * TSIG key (docs/12 §4). `secret` is the KEK envelope (AAD `tsig:<id>`) of the raw key bytes.
 *
 * @property string $id
 * @property string $name FQDN, lowercase, trailing dot
 * @property TsigAlgorithm $algorithm
 * @property string $secret
 * @property Carbon|null $rotated_at last rotation (docs/16 C37); null = never
 */
#[Fillable(['id', 'name', 'algorithm', 'secret', 'rotated_at'])]
#[Hidden(['secret'])]
class TsigKey extends Model
{
    use HasUlids, LogsActivity;

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['name', 'algorithm'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['algorithm' => TsigAlgorithm::class, 'rotated_at' => 'datetime'];
    }
}
