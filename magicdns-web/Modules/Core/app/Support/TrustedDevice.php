<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;

/**
 * "Ask for the code only on new devices" (docs/16 C28): after a successful second factor, an encrypted cookie bound
 * to the user and to the current 2FA setup lets this browser skip the challenge for 30 days.
 */
final class TrustedDevice
{
    public const string COOKIE = 'mdns_trusted_device';

    public static function trusted(Request $request, User $user): bool
    {
        return ($user->preferences['two_factor_new_device_only'] ?? false) === true
            && hash_equals(self::value($user), (string) $request->cookie(self::COOKIE));
    }

    public static function remember(User $user): void
    {
        if (($user->preferences['two_factor_new_device_only'] ?? false) === true) {
            Cookie::queue(self::COOKIE, self::value($user), 60 * 24 * 30, httpOnly: true);
        }
    }

    /**
     * Changes when 2FA is reset or reconfigured, so old cookies stop working.
     */
    private static function value(User $user): string
    {
        return hash_hmac('sha256', $user->getKey().'|'.$user->two_factor_confirmed_at?->getTimestamp().'|'.$user->two_factor_secret, (string) config('app.key'));
    }
}
