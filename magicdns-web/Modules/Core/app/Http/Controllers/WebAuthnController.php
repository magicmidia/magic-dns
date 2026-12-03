<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Contracts\Support\Responsable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Laragear\WebAuthn\Assertion\Validator\AssertionValidation;
use Laragear\WebAuthn\Assertion\Validator\AssertionValidator;
use Laragear\WebAuthn\Http\Requests\AssertionRequest;
use Laragear\WebAuthn\Http\Requests\AttestationRequest;
use Laragear\WebAuthn\Http\Requests\AttestedRequest;
use Modules\Core\Enums\LoginEventType;
use Modules\Core\Listeners\AuthActivitySubscriber;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\TrustedDevice;
use Throwable;

/**
 * Security keys (WebAuthn) as a SECOND factor only (docs/16 C28, decision 8-3): registered from the profile and
 * asserted on the two-factor challenge, after the password. Never a passwordless sign-in.
 */
final class WebAuthnController
{
    public function registerOptions(AttestationRequest $request): Responsable
    {
        return $request->secureRegistration()->toCreate();
    }

    public function register(AttestedRequest $request): RedirectResponse
    {
        $request->save(['alias' => mb_substr((string) $request->input('alias', ''), 0, 100) ?: null]);
        /** @var User $user */
        $user = $request->user();
        activity()->performedOn($user)->log('security key added');
        AuthActivitySubscriber::alert($user, 'two_factor_enabled');

        return back()->with('success', __('Security key added.'));
    }

    public function destroy(Request $request, string $credential): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        $user->webAuthnCredentials()->whereKey($credential)->firstOrFail()->delete();
        activity()->performedOn($user)->log('security key removed');
        AuthActivitySubscriber::alert($user, 'two_factor_disabled');

        return back()->with('success', __('Security key removed.'));
    }

    /**
     * Challenge for the user who already passed the password step (`login.id` in the session).
     */
    public function challengeOptions(AssertionRequest $request): Responsable
    {
        return $request->secureLogin()->toVerify(self::pendingUser($request));
    }

    public function challenge(Request $request, AssertionValidator $validator): JsonResponse
    {
        $user = self::pendingUser($request);

        try {
            $validator->send(new AssertionValidation(AssertionValidation::fromRequest($request)->json, $user))->thenReturn();
        } catch (Throwable) {
            LoginEvents::record(LoginEventType::TwoFactor, $user, false);

            return response()->json(['message' => __('The security key could not be verified.')], 422);
        }

        $remember = (bool) $request->session()->pull('login.remember', false);
        $request->session()->forget('login.id');
        LoginEvents::record(LoginEventType::TwoFactor, $user, true);
        Auth::guard('web')->login($user, $remember);
        $request->session()->regenerate();
        TrustedDevice::remember($user);

        return response()->json(['redirect' => redirect()->intended('/')->getTargetUrl()]);
    }

    private static function pendingUser(Request $request): User
    {
        $user = User::query()->find($request->session()->get('login.id'));
        abort_if($user === null || ! $user->canAccess(), 403);

        return $user;
    }
}
