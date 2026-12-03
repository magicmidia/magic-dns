<?php

namespace App\Providers;

use App\Actions\Fortify\AuthenticateUser;
use App\Actions\Fortify\ChallengeSecondFactor;
use App\Actions\Fortify\CreateNewUser;
use App\Actions\Fortify\ResetUserPassword;
use App\Actions\Fortify\UpdateUserPassword;
use App\Actions\Fortify\UpdateUserProfileInformation;
use App\Http\Responses\HomeLoginResponse;
use App\Models\Passkey;
use App\Models\User;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Inertia\Inertia;
use Laravel\Fortify\Contracts\LoginResponse;
use Laravel\Fortify\Contracts\TwoFactorLoginResponse;
use Laravel\Fortify\Fortify;
use Laravel\Passkeys\Passkeys;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\SsoController;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\Notifier;

class FortifyServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        // Land on the user's "home screen" preference (docs/16 C28).
        $this->app->singleton(LoginResponse::class, HomeLoginResponse::class);
        $this->app->singleton(TwoFactorLoginResponse::class, HomeLoginResponse::class);
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        Fortify::createUsersUsing(CreateNewUser::class);
        Fortify::updateUserProfileInformationUsing(UpdateUserProfileInformation::class);
        Fortify::updateUserPasswordsUsing(UpdateUserPassword::class);
        Fortify::resetUserPasswordsUsing(ResetUserPassword::class);
        Fortify::redirectUserForTwoFactorAuthenticationUsing(ChallengeSecondFactor::class);
        Fortify::authenticateUsing(new AuthenticateUser);
        // Security keys are a second factor only (decision 8-3): no Features::passkeys(), so no passwordless routes.
        Passkeys::usePasskeyModel(Passkey::class);

        RateLimiter::for('login', function (Request $request) {
            $throttleKey = Str::transliterate(Str::lower($request->input(Fortify::username())).'|'.$request->ip());

            $settings = app(SecuritySettings::class);

            // Attempts and lockout length from SecuritySettings (docs/16 C23); hitting the limit is a `lockout` row.
            return Limit::perMinutes($settings->lockout_minutes, $settings->login_max_attempts)->by($throttleKey)
                ->response(function (Request $request, array $headers) {
                    LoginEvents::record(LoginEventType::Lockout, null, false, (string) $request->input(Fortify::username()));
                    Notifier::send('suspicious_login', __('Sign-in locked out'), __('Too many failed sign-ins for :email from :ip.', [
                        'email' => (string) $request->input(Fortify::username()), 'ip' => (string) $request->ip(),
                    ]), subject: 'lockout:'.$request->ip(), audience: Permission::UsersManage, severity: 'warn');

                    return response(__('Too many sign-in attempts. Try again later.'), 429, $headers);
                });
        });

        RateLimiter::for('two-factor', fn (Request $request) => Limit::perMinute(5)->by($request->session()->get('login.id')));

        Fortify::loginView(fn () => Inertia::render('Core::Auth/Login', [
            'status' => session('status'),
            ...SsoController::loginProps(),
        ]));
        Fortify::twoFactorChallengeView(function (Request $request) {
            $user = User::query()->find($request->session()->get('login.id'));

            return Inertia::render('Core::Auth/TwoFactorChallenge', [
                'methods' => [
                    'totp' => $user?->two_factor_confirmed_at !== null,
                    'webauthn' => $user !== null && $user->hasPasskeysEnabled(),
                ],
            ]);
        });
        Fortify::confirmPasswordView(fn () => Inertia::render('Core::Auth/ConfirmPassword'));
        Fortify::requestPasswordResetLinkView(fn () => Inertia::render('Core::Auth/ForgotPassword', [
            'status' => session('status'),
        ]));
        Fortify::resetPasswordView(fn (Request $request) => Inertia::render('Core::Auth/ResetPassword', [
            'token' => $request->route('token'),
            'email' => $request->query('email'),
        ]));
    }
}
