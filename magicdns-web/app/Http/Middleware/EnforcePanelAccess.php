<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\PasswordPolicy;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Response;

/**
 * Panel access policy (docs/16 C23, C27): authorized networks, account state and expiry, mandatory 2FA and
 * password expiry. Pages needed to comply (profile, 2FA setup, password change, logout) stay reachable.
 */
final class EnforcePanelAccess
{
    /** Paths a user who must set up 2FA or change the password can still reach. */
    private const array COMPLIANCE_PATHS = [
        'profile', 'profile/*', 'user/*', 'logout', 'webauthn/*', 'preferences', 'notifications', 'notifications/*',
    ];

    public function handle(Request $request, Closure $next): Response
    {
        if ($request->is('setup', 'setup/*')) {
            return $next($request);
        }

        $settings = app(SecuritySettings::class);
        abort_unless(self::networkAllowed($request, $settings), 403, __('Access from this network is not allowed.'));

        /** @var User|null $user */
        $user = $request->user();
        if ($user === null) {
            return $next($request);
        }

        if (! $user->canAccess() || $user->auth_method === AuthMethod::TokenOnly) {
            Auth::guard('web')->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return redirect()->route('login')->withErrors(['email' => __('This account cannot sign in to the panel.')]);
        }

        if (! $request->is(...self::COMPLIANCE_PATHS)) {
            if (($settings->require_two_factor || $user->require_two_factor) && ! $user->hasTwoFactor()) {
                return redirect()->route('profile')->with('compliance', 'two_factor_required');
            }
            if (PasswordPolicy::expired($user)) {
                return redirect()->route('profile')->with('compliance', 'password_expired');
            }
        }

        return $next($request);
    }

    public static function networkAllowed(Request $request, SecuritySettings $settings): bool
    {
        return $settings->allowed_networks === [] || IpUtils::checkIp((string) $request->ip(), $settings->allowed_networks);
    }
}
