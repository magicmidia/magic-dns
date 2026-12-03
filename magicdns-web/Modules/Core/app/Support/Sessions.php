<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Panel sessions of a user (docs/16 C22), read from the `database` session driver. Clients see a hash of the
 * session id, never the id itself. Ending sessions also rotates the remember-me token, so "remember me" cookies
 * cannot sign the browser back in.
 */
final class Sessions
{
    /**
     * @return list<array{key: string, ip: string|null, network: string, country: string|null, user_agent: string|null, last_activity: string, current: bool}>
     */
    public static function of(User $user, ?string $currentId = null): array
    {
        if (config('session.driver') !== 'database') {
            return [];
        }

        return DB::table((string) config('session.table', 'sessions'))->where('user_id', $user->getKey())
            ->orderByDesc('last_activity')->get(['id', 'ip_address', 'user_agent', 'last_activity'])
            ->map(function (object $row) use ($currentId): array {
                $where = GeoIp::locate($row->ip_address);

                return [
                    'key' => self::key((string) $row->id),
                    'ip' => $row->ip_address,
                    'network' => $where['network'],
                    'country' => $where['country'],
                    'user_agent' => $row->user_agent,
                    'last_activity' => Carbon::createFromTimestamp((int) $row->last_activity)->toIso8601String(),
                    'current' => $row->id === $currentId,
                ];
            })->values()->all();
    }

    /**
     * Ends one session (by key) or every session of $user except $keepId; returns how many were ended.
     */
    public static function end(User $user, ?string $key = null, ?string $keepId = null): int
    {
        $table = (string) config('session.table', 'sessions');
        $ids = DB::table($table)->where('user_id', $user->getKey())->pluck('id')
            ->map(fn ($id): string => (string) $id)
            ->filter(fn (string $id): bool => $id !== $keepId && ($key === null || hash_equals(self::key($id), $key)))
            ->values();

        DB::table($table)->whereIn('id', $ids)->delete();
        if ($key === null) {
            DB::table('users')->where('id', $user->getKey())->update(['remember_token' => Str::random(60)]);
        }

        return $ids->count();
    }

    public static function key(string $id): string
    {
        return hash_hmac('sha256', $id, (string) config('app.key'));
    }
}
