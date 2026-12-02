<?php

declare(strict_types=1);

namespace Modules\Core\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Modules\Core\Support\AuditChain;
use Spatie\Activitylog\Models\Activity as SpatieActivity;

/**
 * Append-only (docs/16 C12): database triggers refuse UPDATE/DELETE outside the retention routine.
 */
class Activity extends SpatieActivity
{
    use HasUlids;

    protected static function booted(): void
    {
        static::creating(AuditChain::chain(...));
        static::created(fn () => AuditChain::released());
    }
}
