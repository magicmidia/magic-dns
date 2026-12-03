<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Modules\Core\Support\Sessions;

/**
 * Ending panel sessions (docs/16 C22): one's own (Profile → Sessions) or another user's (users.manage).
 */
final class SessionController
{
    public function destroy(Request $request, string $key): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        abort_if(Sessions::end($user, $key, keepId: $request->session()->getId()) === 0, 404);

        return back()->with('success', __('Session ended.'));
    }

    public function destroyOthers(Request $request): RedirectResponse
    {
        /** @var User $user */
        $user = $request->user();
        Sessions::end($user, keepId: $request->session()->getId());

        return back()->with('success', __('Other sessions ended.'));
    }

    public function destroyForUser(Request $request, User $user, ?string $key = null): RedirectResponse
    {
        $ended = Sessions::end($user, $key, keepId: $request->user()?->is($user) ? $request->session()->getId() : null);
        abort_if($key !== null && $ended === 0, 404);
        activity()->performedOn($user)->withProperties(['sessions' => $ended])->log('sessions ended');

        return back()->with('success', __('Session ended.'));
    }
}
