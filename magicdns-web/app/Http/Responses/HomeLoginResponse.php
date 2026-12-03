<?php

declare(strict_types=1);

namespace App\Http\Responses;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Laravel\Fortify\Contracts\LoginResponse;
use Laravel\Fortify\Contracts\TwoFactorLoginResponse;
use Modules\Core\Http\Controllers\PreferencesController;
use Symfony\Component\HttpFoundation\Response;

/**
 * After the password (and the second factor) the user lands on their "home screen" preference (docs/16 C28), unless
 * a protected page sent them to the login first.
 */
final class HomeLoginResponse implements LoginResponse, TwoFactorLoginResponse
{
    /**
     * @param  Request  $request
     */
    public function toResponse($request): Response
    {
        if ($request->wantsJson()) {
            return new JsonResponse(['two_factor' => false]);
        }

        $user = $request->user();

        return redirect()->intended($user instanceof User ? PreferencesController::home($user) : '/');
    }
}
