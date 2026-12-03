<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\LoginEventType;

/**
 * Panel access history (docs/16 C22): one login_events row per sign-in, 2FA, failure, lockout, logout and export.
 */
final class LoginEvents
{
    public static function record(LoginEventType $event, ?User $user, bool $success, ?string $email = null, ?Request $request = null): void
    {
        $request ??= request();

        DB::table('login_events')->insert([
            'id' => strtolower((string) Str::ulid()),
            'user_id' => $user?->getKey(),
            'email' => Str::limit((string) ($email ?? $user?->email), 250, ''),
            'event' => $event->value,
            'ip' => $request->ip(),
            'user_agent' => Str::limit((string) $request->userAgent(), 500, ''),
            'result' => $success ? 'success' : 'failure',
            'created_at' => now(),
        ]);
    }

    /**
     * True when $user never signed in successfully from this IP and browser before (security alert e-mail, C28).
     */
    public static function isNewDevice(User $user, Request $request): bool
    {
        return ! DB::table('login_events')
            ->where('user_id', $user->getKey())
            ->whereIn('event', [LoginEventType::Login->value, LoginEventType::Sso->value])
            ->where('result', 'success')
            ->where('ip', $request->ip())
            ->where('user_agent', Str::limit((string) $request->userAgent(), 500, ''))
            ->exists();
    }

    /**
     * Row shape shared by the access log page, the CSV export and the user detail page.
     *
     * @return array<string, mixed>
     */
    public static function present(object $row): array
    {
        $where = GeoIp::locate($row->ip);

        return [
            'id' => $row->id,
            'user_id' => $row->user_id,
            'email' => $row->email,
            'event' => $row->event,
            'ip' => $row->ip,
            'network' => $where['network'],
            'country' => $where['country'],
            'user_agent' => $row->user_agent,
            'result' => $row->result,
            'created_at' => Carbon::parse($row->created_at)->toIso8601String(),
        ];
    }
}
