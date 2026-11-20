<?php

declare(strict_types=1);

namespace Modules\Filtering\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Model;

/**
 * Normalized list text (docs/10 §2). Kept apart from Blocklist so listing lists never loads megabytes.
 *
 * @property string $blocklist_id
 * @property string $sha256
 * @property string $content
 */
#[Fillable(['blocklist_id', 'sha256', 'content'])]
class BlocklistContent extends Model
{
    public const CREATED_AT = null;

    public $incrementing = false;

    protected $primaryKey = 'blocklist_id';

    protected $keyType = 'string';
}
