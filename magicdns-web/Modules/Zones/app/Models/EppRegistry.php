<?php

declare(strict_types=1);

namespace Modules\Zones\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Domain registry reached by EPP to submit DS records (docs/16 C35, decision 8-6). The password never leaves the
 * Control Plane (`encrypted` cast, hidden).
 *
 * @property string $id
 * @property string $name
 * @property string $host
 * @property int $port
 * @property string $username
 * @property string $password
 * @property list<string> $suffixes zone suffixes served (absolute, e.g. "com.br.")
 * @property Carbon|null $last_used_at
 * @property string|null $last_error
 */
#[Fillable(['name', 'host', 'port', 'username', 'password', 'suffixes', 'last_used_at', 'last_error'])]
#[Hidden(['password'])]
class EppRegistry extends Model
{
    use HasUlids, LogsActivity;

    /**
     * Registry of the zone: the longest suffix that ends the zone's parent.
     */
    public static function forZone(string $zone): ?self
    {
        $best = null;
        $length = -1;
        foreach (self::query()->get() as $registry) {
            foreach ($registry->suffixes as $suffix) {
                $suffix = rtrim(strtolower($suffix), '.').'.';
                if (str_ends_with($zone, '.'.$suffix) && strlen($suffix) > $length) {
                    [$best, $length] = [$registry, strlen($suffix)];
                }
            }
        }

        return $best;
    }

    /**
     * @return array<string, mixed>
     */
    public function summary(): array
    {
        return [
            'id' => $this->id, 'name' => $this->name, 'host' => $this->host, 'port' => $this->port, 'username' => $this->username,
            'suffixes' => $this->suffixes, 'last_used_at' => $this->last_used_at?->toIso8601String(), 'last_error' => $this->last_error,
        ];
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['name', 'host', 'port', 'username', 'suffixes'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['password' => 'encrypted', 'suffixes' => 'array', 'port' => 'integer', 'last_used_at' => 'datetime'];
    }
}
