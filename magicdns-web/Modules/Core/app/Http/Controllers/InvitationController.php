<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Support\PasswordPolicy;

/**
 * Accepting an invitation (docs/16 C27): signed 72 h link → choose a password → account becomes active.
 */
final class InvitationController
{
    public function show(Request $request, User $user): Response
    {
        self::ensurePending($request, $user);

        return Inertia::render('Core::Auth/AcceptInvitation', [
            'name' => $user->name,
            'email' => $user->email,
            'action' => $request->fullUrl(),
        ]);
    }

    public function accept(Request $request, User $user): RedirectResponse
    {
        self::ensurePending($request, $user);
        $data = $request->validate(['password' => ['required', 'string', 'confirmed', ...PasswordPolicy::rules($user)]]);

        $user->forceFill(['password' => $data['password'], 'status' => UserStatus::Active, 'invited_at' => null])->save();

        return redirect()->route('login')->with('status', __('Invitation accepted. You can sign in now.'));
    }

    private static function ensurePending(Request $request, User $user): void
    {
        abort_unless(
            $user->status === UserStatus::Invited && (string) $user->invited_at?->getTimestamp() === (string) $request->query('stamp'),
            410,
            __('This invitation is no longer valid.'),
        );
    }
}
