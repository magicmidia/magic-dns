<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * Single-use, short-lived; only the SHA-256 of the token is stored.
 *
 * @property string $id
 * @property string|null $name
 * @property string|null $cluster_id
 * @property Carbon $expires_at
 * @property Carbon|null $used_at
 */
#[Fillable(['token_hash', 'name', 'cluster_id', 'expires_at', 'used_at', 'node_id', 'created_by'])]
class NodeRegistrationToken extends Model
{
    use HasUlids;

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'used_at' => 'datetime',
        ];
    }
}
