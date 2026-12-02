<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Named ACL (docs/16 C6): referenced as `acl:<name>` in any CIDR list of the node configuration.
 *
 * @property string $id
 * @property string $name
 * @property list<string> $cidrs
 * @property string|null $description
 */
#[Fillable(['name', 'cidrs', 'description'])]
class NamedAcl extends Model
{
    use HasUlids, LogsActivity;

    public const string NAME_PATTERN = '/^[a-z0-9][a-z0-9_-]{0,79}$/';

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['cidrs' => 'array'];
    }
}
