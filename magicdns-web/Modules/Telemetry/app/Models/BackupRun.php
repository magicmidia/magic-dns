<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * @property string $id
 * @property string $kind backup | restore
 * @property string $trigger schedule | manual | cli
 * @property string $status running | ok | failed
 * @property string $destination
 * @property string|null $path
 * @property int|null $size_bytes
 * @property array{tables?: array<string, int>, zones?: int, records?: int, keys?: bool, bind?: bool}|null $contents
 * @property bool $encrypted
 * @property string|null $error
 * @property string|null $user_id
 * @property Carbon $started_at
 * @property Carbon|null $finished_at
 */
#[Fillable(['kind', 'trigger', 'status', 'destination', 'path', 'size_bytes', 'contents', 'encrypted', 'error', 'user_id', 'started_at', 'finished_at'])]
class BackupRun extends Model
{
    use HasUlids;

    public $timestamps = false;

    protected function casts(): array
    {
        return ['contents' => 'array', 'encrypted' => 'boolean', 'size_bytes' => 'integer', 'started_at' => 'datetime', 'finished_at' => 'datetime'];
    }
}
