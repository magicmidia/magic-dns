<?php

declare(strict_types=1);

namespace Modules\Telemetry\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Key of the query APIs (docs/16 C30), sent in `X-API-Key`. Only its SHA-256 is stored.
 *
 * @property string $id
 * @property string $name
 * @property string $prefix mdns_pub_xxxx | mdns_int_xxxx
 * @property string $hash
 * @property list<string> $apis public_apis ids; empty = all
 * @property list<string> $origins `https://host` origins or CIDRs; `*` = anywhere
 * @property int $rpm
 * @property Carbon|null $expires_at
 * @property Carbon|null $revoked_at
 * @property Carbon|null $last_used_at
 */
#[Fillable(['name', 'prefix', 'hash', 'apis', 'origins', 'rpm', 'expires_at', 'revoked_at', 'last_used_at'])]
class PublicApiKey extends Model
{
    use HasUlids, LogsActivity;

    protected $hidden = ['hash'];

    /**
     * New key: [model, plain key shown once].
     *
     * @param  array{name: string, internal: bool, apis: list<string>, origins: list<string>, rpm: int, expires_at: Carbon|null}  $data
     * @return array{0: self, 1: string}
     */
    public static function issue(array $data): array
    {
        $plain = ($data['internal'] ? 'mdns_int_' : 'mdns_pub_').bin2hex(random_bytes(24));
        $key = self::query()->create([...array_diff_key($data, ['internal' => true]), 'prefix' => substr($plain, 0, 13), 'hash' => hash('sha256', $plain)]);

        return [$key, $plain];
    }

    public static function findValid(string $plain): ?self
    {
        $key = self::query()->where('hash', hash('sha256', $plain))->first();

        return $key !== null && $key->revoked_at === null && ($key->expires_at === null || $key->expires_at->isFuture()) ? $key : null;
    }

    public function allows(PublicApi $api): bool
    {
        return $this->apis === [] || in_array($api->id, $this->apis, true);
    }

    /**
     * Origin check of "key + origin" APIs: the `Origin` header against site origins, the client IP against CIDRs.
     */
    public function allowsOrigin(?string $origin, string $ip): bool
    {
        foreach ($this->origins as $allowed) {
            if ($allowed === '*'
                || (str_contains($allowed, '://') ? $origin !== null && strcasecmp(rtrim($allowed, '/'), $origin) === 0 : IpUtils::checkIp($ip, $allowed))) {
                return true;
            }
        }

        return false;
    }

    public function getActivitylogOptions(): LogOptions
    {
        return LogOptions::defaults()->logOnly(['name', 'prefix', 'apis', 'origins', 'rpm', 'expires_at', 'revoked_at'])->logOnlyDirty()->dontLogEmptyChanges();
    }

    protected function casts(): array
    {
        return ['apis' => 'array', 'origins' => 'array', 'rpm' => 'integer', 'expires_at' => 'datetime', 'revoked_at' => 'datetime', 'last_used_at' => 'datetime'];
    }
}
