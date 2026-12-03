<?php

declare(strict_types=1);

namespace App\Actions\Fortify;

use App\Models\User;
use Illuminate\Http\Request;
use Laravel\Fortify\Actions\RedirectIfTwoFactorAuthenticatable;
use Modules\Core\Support\TrustedDevice;

/**
 * Second factor after the password (docs/16 C28): TOTP and/or WebAuthn security keys (decision 8-3, keys are never a
 * first factor). With the "ask only on new devices" preference, a device that already passed the challenge skips it.
 */
final class ChallengeSecondFactor extends RedirectIfTwoFactorAuthenticatable
{
    /**
     * @param  Request  $request
     * @param  callable  $next
     * @return mixed
     */
    public function handle($request, $next)
    {
        /** @var User $user */
        $user = $this->validateCredentials($request);

        if ($user->hasTwoFactor() && ! TrustedDevice::trusted($request, $user)) {
            return $this->twoFactorChallengeResponse($request, $user);
        }

        return $next($request);
    }
}
