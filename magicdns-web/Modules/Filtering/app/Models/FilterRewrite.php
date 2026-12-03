<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Internal-DNS rewrite (docs/16 C40): `domain` (or `*.domain`) answered with `answer` (IPv4, IPv6 or a host name),
 * for the clients of a policy (null = everyone) on some nodes ([] = every node).
 *
 * @property string $id
 * @property string $domain
 * @property string $answer
 * @property string|null $policy_id
 * @property list<string> $node_ids
 * @property bool $enabled
 * @property string|null $comment
 */
#[Fillable(['domain', 'answer', 'policy_id', 'node_ids', 'enabled', 'comment'])]
class FilterRewrite extends Model
{
    use HasUlids, LogsActivity;

    /**
     * @return BelongsTo<FilterPolicy, $this>
     */
    public function policy(): BelongsTo
    {
        return $this->belongsTo(FilterPolicy::class, 'policy_id');
    }

    /**
     * Bundle entry: `{domain, target, node_ids}` (`node_ids` [] = every node).
     *
     * @return array{domain: string, target: string, node_ids: list<string>}
     */
    public function toBundle(): array
    {
        return ['domain' => $this->domain, 'target' => $this->answer, 'node_ids' => $this->node_ids];
    }

    /**
     * @return array<string, mixed>
     */
    public function summary(): array
    {
        return [
            'id' => $this->id, 'domain' => $this->domain, 'answer' => $this->answer, 'policy_id' => $this->policy_id,
            'node_ids' => $this->node_ids, 'enabled' => $this->enabled, 'comment' => $this->comment,
        ];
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
        return ['node_ids' => 'array', 'enabled' => 'boolean'];
    }
}
