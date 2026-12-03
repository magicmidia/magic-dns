<?php

declare(strict_types=1);

namespace App\Actions\Fortify;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Timebox;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Settings\SsoSettings;

/**
 * Password sign-in (Fortify::authenticateUsing): valid password AND an account that may use it (docs/16 C21,
 * C27): active and not expired, not `token_only`, and — when SSO is required or the account is an SSO one — only
 * accounts with emergency access. Every refusal looks the same (no account enumeration).
 */
final class AuthenticateUser
{
    public function __invoke(Request $request): ?User
    {
        return (new Timebox)->call(function () use ($request): ?User {
            $user = User::query()->where('email', (string) $request->input('email'))->first();
            if ($user === null || ! Hash::check((string) $request->input('password'), $user->password)) {
                return null;
            }

            $sso = app(SsoSettings::class);
            $ssoOnly = $user->auth_method === AuthMethod::Sso || ($sso->enabled && $sso->sso_required);

            return $user->canAccess() && $user->auth_method !== AuthMethod::TokenOnly && (! $ssoOnly || $user->emergency_access)
                ? $user
                : null;
        }, 200000);
    }
}
