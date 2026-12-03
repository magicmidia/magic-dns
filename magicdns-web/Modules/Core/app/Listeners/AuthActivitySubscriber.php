<?php

declare(strict_types=1);

namespace Modules\Core\Listeners;

use App\Models\User;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Events\Dispatcher;
use Illuminate\Support\Facades\DB;
use Laravel\Fortify\Events\PasswordUpdatedViaController;
use Laravel\Fortify\Events\TwoFactorAuthenticationConfirmed;
use Laravel\Fortify\Events\TwoFactorAuthenticationDisabled;
use Laravel\Fortify\Events\TwoFactorAuthenticationFailed;
use Laravel\Fortify\Events\ValidTwoFactorAuthenticationCodeProvided;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Notifications\SecurityAlert;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\TrustedDevice;

/**
 * Panel access history (docs/16 C22) and security e-mails (C28) from the auth and Fortify events.
 */
final class AuthActivitySubscriber
{
    /** Request attribute set by SsoController before Auth::login. */
    public const string VIA_SSO = 'magicdns.login_via_sso';

    public function login(Login $event): void
    {
        if ($event->guard !== 'web' || ! $event->user instanceof User) {
            return;
        }

        $user = $event->user;
        $request = request();
        $known = DB::table('login_events')->where('user_id', $user->getKey())->where('result', 'success')
            ->whereIn('event', [LoginEventType::Login->value, LoginEventType::Sso->value])->exists();
        $newDevice = $known && LoginEvents::isNewDevice($user, $request);

        LoginEvents::record($request->attributes->get(self::VIA_SSO) ? LoginEventType::Sso : LoginEventType::Login, $user, true);
        DB::table('users')->where('id', $user->getKey())->update(['last_login_at' => now()]);

        if ($newDevice) {
            self::alert($user, 'new_login', ['ip' => (string) $request->ip(), 'browser' => (string) $request->userAgent()]);
        }
    }

    public function failed(Failed $event): void
    {
        if ($event->guard === 'web') {
            $user = $event->user instanceof User ? $event->user : null;
            LoginEvents::record(LoginEventType::Failed, $user, false, (string) ($event->credentials['email'] ?? ''));
        }
    }

    public function logout(Logout $event): void
    {
        if ($event->guard === 'web' && $event->user instanceof User) {
            LoginEvents::record(LoginEventType::Logout, $event->user, true);
        }
    }

    public function twoFactorPassed(ValidTwoFactorAuthenticationCodeProvided $event): void
    {
        LoginEvents::record(LoginEventType::TwoFactor, $event->user, true);
        TrustedDevice::remember($event->user);
    }

    public function twoFactorFailed(TwoFactorAuthenticationFailed $event): void
    {
        LoginEvents::record(LoginEventType::TwoFactor, $event->user, false);
    }

    public function twoFactorConfirmed(TwoFactorAuthenticationConfirmed $event): void
    {
        self::alert($event->user, 'two_factor_enabled');
    }

    public function twoFactorDisabled(TwoFactorAuthenticationDisabled $event): void
    {
        self::alert($event->user, 'two_factor_disabled');
    }

    public function passwordChanged(PasswordUpdatedViaController|PasswordReset $event): void
    {
        if ($event->user instanceof User) {
            self::alert($event->user, 'password_changed');
        }
    }

    /**
     * @param  array<string, string>  $details
     */
    public static function alert(User $user, string $kind, array $details = []): void
    {
        if (($user->preferences['security_alerts'] ?? true) !== false) {
            $user->notify(new SecurityAlert($kind, $details));
        }
    }

    /**
     * @return array<class-string, string>
     */
    public function subscribe(Dispatcher $events): array
    {
        return [
            Login::class => 'login',
            Failed::class => 'failed',
            Logout::class => 'logout',
            ValidTwoFactorAuthenticationCodeProvided::class => 'twoFactorPassed',
            TwoFactorAuthenticationFailed::class => 'twoFactorFailed',
            TwoFactorAuthenticationConfirmed::class => 'twoFactorConfirmed',
            TwoFactorAuthenticationDisabled::class => 'twoFactorDisabled',
            PasswordUpdatedViaController::class => 'passwordChanged',
            PasswordReset::class => 'passwordChanged',
        ];
    }
}
