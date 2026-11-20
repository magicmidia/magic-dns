<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Immutable snapshot of a published zone (docs/03 §2.1).
 *
 * @property int $serial
 * @property array{type?: string, forwarders?: list<string>, soa: array<string, mixed>, records: list<array<string, mixed>>, dnssec?: array<string, mixed>, transfer?: array<string, mixed>, tsig_key?: string|null} $snapshot
 * @property array{added: int, removed: int}|null $diff_summary
 */
#[Fillable(['zone_id', 'serial', 'snapshot', 'diff_summary', 'created_by'])]
class ZoneRevision extends Model
{
    use HasUlids;

    public const UPDATED_AT = null;

    /**
     * @return BelongsTo<Zone, $this>
     */
    public function zone(): BelongsTo
    {
        return $this->belongsTo(Zone::class);
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'serial' => 'integer',
            'snapshot' => 'array',
            'diff_summary' => 'array',
        ];
    }
}
