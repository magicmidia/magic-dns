<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * Resolved configuration of a magic-dnsd node, read by the gateway through gw_v1_node_config (docs/16 §2.7).
 *
 * @property string $node_id
 * @property int $revision
 * @property array<string, array<string, mixed>> $config
 * @property Carbon|null $updated_at
 */
#[Fillable(['node_id', 'revision', 'config'])]
class NodeConfig extends Model
{
    public const null CREATED_AT = null;

    public $incrementing = false;

    protected $primaryKey = 'node_id';

    protected $keyType = 'string';

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['revision' => 'integer', 'config' => 'array'];
    }
}
