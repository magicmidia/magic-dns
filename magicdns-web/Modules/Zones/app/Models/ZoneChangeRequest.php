<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;

/**
 * Publication request of a critical zone (docs/16 C34): the pending records waiting for a second user's approval.
 *
 * @property string $id
 * @property string $zone_id
 * @property string|null $requested_by
 * @property string $status pending | approved | rejected | cancelled
 * @property list<array<string, mixed>> $base_records published records when the request was made
 * @property list<array<string, mixed>> $records records the approval publishes
 * @property array<string, mixed> $diff RevisionDiff of base_records → records
 * @property string|null $comment
 * @property string|null $decided_by
 * @property Carbon|null $decided_at
 * @property Carbon|null $created_at
 */
#[Fillable(['zone_id', 'requested_by', 'status', 'base_records', 'records', 'diff', 'comment', 'decided_by', 'decided_at'])]
class ZoneChangeRequest extends Model
{
    use HasUlids;

    /**
     * @return BelongsTo<Zone, $this>
     */
    public function zone(): BelongsTo
    {
        return $this->belongsTo(Zone::class);
    }

    /**
     * @return array<string, mixed>
     */
    public function summary(): array
    {
        return [
            'id' => $this->id,
            'status' => $this->status,
            'requested_by' => $this->requested_by,
            'requested_by_name' => self::userName($this->requested_by),
            'comment' => $this->comment,
            'diff' => $this->diff,
            'decided_by' => $this->decided_by,
            'decided_by_name' => self::userName($this->decided_by),
            'decided_at' => $this->decided_at?->toIso8601String(),
            'created_at' => $this->created_at?->toIso8601String(),
        ];
    }

    /**
     * shortcut: reads Core's users table directly (no Core read contract for names yet).
     */
    private static function userName(?string $id): ?string
    {
        return $id === null ? null : DB::table('users')->where('id', $id)->value('name');
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['base_records' => 'array', 'records' => 'array', 'diff' => 'array', 'decided_at' => 'datetime'];
    }
}
