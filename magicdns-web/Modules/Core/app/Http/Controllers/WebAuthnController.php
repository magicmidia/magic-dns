<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Actions\DeletePasskey;
use Laravel\Passkeys\Actions\GenerateRegistrationOptions;
use Laravel\Passkeys\Actions\GenerateVerificationOptions;
use Laravel\Passkeys\Actions\StorePasskey;
use Laravel\Passkeys\Actions\VerifyPasskey;
use Laravel\Passkeys\Http\Requests\PasskeyRegistrationRequest;
use Laravel\Passkeys\Http\Requests\PasskeyVerificationRequest;
use Laravel\Passkeys\Support\WebAuthn;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Listeners\AuthActivitySubscriber;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\TrustedDevice;

/**
 * Security keys (WebAuthn, `laravel/passkeys`) as a SECOND factor only (docs/16 C28, decision 8-3): registered from
 * the profile and asserted on the two-factor challenge, after the password. The package's passwordless routes stay
 * off (Fortify calls Passkeys::ignoreRoutes() and the `passkeys` feature is not enabled).
 */
final class WebAuthnController
{
    public function registerOptions(Request $request, GenerateRegistrationOptions $generate): JsonResponse
    {
        /** @var User $user */
        $user = $request->user();
        $options = $generate($user);
        $request->session()->put('passkey.registration_options', WebAuthn::toJson($options));

        return response()->json(['options' => WebAuthn::toBrowserArray($options)]);
    }

    public function register(PasskeyRegistrationRequest $request, StorePasskey $store): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        $store($user, mb_substr($request->string('name')->toString(), 0, 100), $request->credential(), $request->registrationOptions());
        activity()->performedOn($user)->log('security key added');
        AuthActivitySubscriber::alert($user, 'two_factor_enabled');

        return back()->with('success', __('Security key added.'));
    }

    public function destroy(Request $request, string $credential, DeletePasskey $delete): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        $delete($user, $user->passkeys()->whereKey($credential)->firstOrFail());
        activity()->performedOn($user)->log('security key removed');
        AuthActivitySubscriber::alert($user, 'two_factor_disabled');

        return back()->with('success', __('Security key removed.'));
    }

    /**
     * Challenge for the user who already passed the password step (`login.id` in the session): only that user's keys
     * are allowed.
     */
    public function challengeOptions(Request $request, GenerateVerificationOptions $generate): JsonResponse
    {
        $options = $generate(self::pendingUser($request));
        $request->session()->put('passkey.verification_options', WebAuthn::toJson($options));

        return response()->json(['options' => WebAuthn::toBrowserArray($options)]);
    }

    public function challenge(PasskeyVerificationRequest $request, VerifyPasskey $verify): JsonResponse
    {
        $user = self::pendingUser($request);

        try {
            // Passing the user rejects a key registered to another account.
            $verify($request->credential(), $request->verificationOptions(), $user);
        } catch (ValidationException) {
            LoginEvents::record(LoginEventType::TwoFactor, $user, false);

            return response()->json(['message' => __('The security key could not be verified.')], 422);
        }

        $remember = (bool) $request->session()->pull('login.remember', false);
        $request->session()->forget('login.id');
        LoginEvents::record(LoginEventType::TwoFactor, $user, true);
        Auth::guard('web')->login($user, $remember);
        $request->session()->regenerate();
        TrustedDevice::remember($user);

        return response()->json(['redirect' => redirect()->intended(PreferencesController::home($user))->getTargetUrl()]);
    }

    private static function pendingUser(Request $request): User
    {
        $user = User::query()->find($request->session()->get('login.id'));
        abort_if($user === null || ! $user->canAccess(), 403);

        return $user;
    }
}
