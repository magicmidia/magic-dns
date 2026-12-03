<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;

/**
 * Read-only query API served under /public/v1 (docs/16 C30); a draft (`published` off) answers 404.
 *
 * @property string $id
 * @property string $name
 * @property string|null $description
 * @property string $method
 * @property string $path
 * @property string $source domains | availability | records | status
 * @property string $format json | json_text | json_xml
 * @property list<string> $fields
 * @property bool $include_internal
 * @property bool $include_reverse
 * @property string $auth public | key | key_origin
 * @property int $rpm
 * @property int $daily_quota 0 = no quota
 * @property int $cache_ttl seconds
 * @property string $cors `*` or comma-separated origins
 * @property bool $published
 * @property bool $log_calls
 */
#[Fillable(['name', 'description', 'method', 'path', 'source', 'format', 'fields', 'include_internal', 'include_reverse', 'auth', 'rpm', 'daily_quota', 'cache_ttl', 'cors', 'published', 'log_calls'])]
class PublicApi extends Model
{
    use HasUlids, LogsActivity;

    public const array SOURCES = ['domains', 'availability', 'records', 'status'];

    public const array FORMATS = ['json', 'json_text', 'json_xml'];

    public const array AUTHS = ['public', 'key', 'key_origin'];

    /** Whois fields that may be exposed. */
    public const array FIELDS = ['status', 'nameservers', 'dnssec', 'dates', 'records', 'contact'];

    /**
     * `{param}` names of the path, in order.
     *
     * @return list<string>
     */
    public function params(): array
    {
        preg_match_all('/\{([a-z_][a-z0-9_]*)\}/i', $this->path, $m);

        return $m[1];
    }

    /**
     * Path parameters when $path matches this API, else null.
     *
     * @return array<string, string>|null
     */
    public function match(string $path): ?array
    {
        $regex = '#^'.preg_replace('/\\\\\{([a-z_][a-z0-9_]*)\\\\\}/i', '(?<$1>[^/]+)', preg_quote(rtrim($this->path, '/'), '#')).'$#i';
        if (preg_match($regex, rtrim($path, '/'), $m) !== 1) {
            return null;
        }

        return array_map('rawurldecode', array_filter($m, 'is_string', ARRAY_FILTER_USE_KEY));
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logFillable()->logOnlyDirty()->dontLogEmptyChanges();
    }

    protected function casts(): array
    {
        return ['fields' => 'array', 'include_internal' => 'boolean', 'include_reverse' => 'boolean', 'rpm' => 'integer', 'daily_quota' => 'integer',
            'cache_ttl' => 'integer', 'published' => 'boolean', 'log_calls' => 'boolean'];
    }
}
