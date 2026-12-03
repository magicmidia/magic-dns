<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Password;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Actions\SaveUserAction;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\AuthMethod;
use Modules\Core\Enums\Role;
use Modules\Core\Enums\UserStatus;
use Modules\Core\Http\Resources\ActivityResource;
use Modules\Core\Models\Activity;
use Modules\Core\Models\Team;
use Modules\Core\Notifications\InvitationNotification;
use Modules\Core\Support\LoginEvents;
use Modules\Core\Support\Sessions;

/**
 * Users (docs/16 C27, M-ADMIN / M-USER): list, form, detail page and account actions.
 */
final class UserController
{
    public function index(): Response
    {
        return Inertia::render('Core::Users', [
            'users' => User::query()->with(['roles', 'teams:id,name'])->orderBy('name')->get()
                ->map(fn (User $u): array => [
                    'id' => $u->id,
                    'name' => $u->name,
                    'email' => $u->email,
                    'role' => $u->getRoleNames()->first(),
                    'teams' => $u->teams->map(fn (Team $t): array => ['name' => $t->name, 'role' => $t->getRelationValue('pivot')?->getAttribute('role')])->values(),
                    'two_factor_enabled' => $u->two_factor_confirmed_at !== null,
                    'status' => $u->status->value,
                    'auth_method' => $u->auth_method->value,
                    'access_expires_at' => $u->access_expires_at?->toIso8601String(),
                    'last_login_at' => $u->getAttribute('last_login_at')?->toIso8601String(),
                ]),
            'roles' => array_column(Role::cases(), 'value'),
            'authMethods' => array_column(AuthMethod::cases(), 'value'),
            ...RoleController::props(),
        ]);
    }

    public function show(Request $request, User $user): Response
    {
        $since = now()->subDays(30);
        $events = DB::table('login_events')->where('user_id', $user->getKey());

        return Inertia::render('Core::UserShow', [
            'user' => [
                ...$user->only(['id', 'name', 'email', 'phone', 'job_title', 'require_two_factor', 'allow_api_tokens', 'restrict_to_networks', 'restrict_zones', 'emergency_access']),
                'role' => $user->getRoleNames()->first(),
                'status' => $user->status->value,
                'auth_method' => $user->auth_method->value,
                'access_expires_at' => $user->access_expires_at?->toIso8601String(),
                'invited_at' => $user->getAttribute('invited_at')?->toIso8601String(),
                'last_login_at' => $user->getAttribute('last_login_at')?->toIso8601String(),
                'two_factor_enabled' => $user->two_factor_confirmed_at !== null,
                'security_keys' => $user->passkeys()->count(),
            ],
            'summary' => [
                'logins_30d' => (clone $events)->whereIn('event', ['login', 'sso'])->where('result', 'success')->where('created_at', '>=', $since)->count(),
                'failed_30d' => (clone $events)->where('result', 'failure')->where('created_at', '>=', $since)->count(),
                'changes_30d' => Activity::query()->where('causer_id', $user->getKey())->where('created_at', '>=', $since)->count(),
            ],
            'zones' => [
                // shortcut: zone names read from Zones' table directly (display only).
                'direct' => DB::table('user_zone_scopes')->join('zones', 'zones.id', '=', 'user_zone_scopes.zone_id')
                    ->where('user_zone_scopes.user_id', $user->getKey())->orderBy('zones.name')->get(['zones.id', 'zones.name']),
                'teams' => $user->teams()->with('teamScopes')->get()->map(fn (Team $t): array => [
                    'id' => $t->id, 'name' => $t->name, 'role' => $t->getRelationValue('pivot')?->getAttribute('role'),
                    'scopes' => $t->getRelationValue('teamScopes'),
                ])->values(),
            ],
            'sessions' => Sessions::of($user),
            'tokens' => ApiTokenController::rows($user),
            'access' => (clone $events)->orderByDesc('created_at')->limit(50)->get()->map(fn (object $row): array => LoginEvents::present($row))->values(),
            'activity' => ActivityResource::collection(
                Activity::query()->with('causer')->where('causer_id', $user->getKey())->latest('id')->limit(50)->get()
            )->resolve($request),
        ]);
    }

    public function store(UserData $data, SaveUserAction $save): RedirectResponse
    {
        $save->handle($data);

        return back()->with('success', $data->invite ? __('Invitation sent.') : __('User saved.'));
    }

    public function update(User $user, UserData $data, SaveUserAction $save, Request $request): RedirectResponse
    {
        $save->handle($data, $user, $request->user());

        return back()->with('success', __('User saved.'));
    }

    public function destroy(User $user, Request $request): RedirectResponse
    {
        if ($request->user()?->is($user)) {
            return back()->withErrors(['user' => __('You cannot delete your own account.')]);
        }

        // Also "cancel invitation" (M-ADMIN): an invited account is simply removed.
        $user->delete();

        return back()->with('success', $user->status === UserStatus::Invited ? __('Invitation canceled.') : __('User deleted.'));
    }

    public function invite(User $user): RedirectResponse
    {
        abort_unless($user->status === UserStatus::Invited, 409, __('This account is not waiting for an invitation.'));
        $user->forceFill(['invited_at' => now()])->save();
        $user->notify(new InvitationNotification);

        return back()->with('success', __('Invitation sent.'));
    }

    /**
     * Suspended accounts cannot sign in, lose their sessions and their tokens stop working (docs/16 C27).
     */
    public function suspend(User $user, Request $request): RedirectResponse
    {
        if ($request->user()?->is($user)) {
            return back()->withErrors(['user' => __('You cannot suspend your own account.')]);
        }

        $user->forceFill(['status' => UserStatus::Suspended])->save();
        Sessions::end($user);

        return back()->with('success', __('User suspended.'));
    }

    public function reactivate(User $user): RedirectResponse
    {
        abort_unless($user->status === UserStatus::Suspended, 409);
        $user->forceFill(['status' => UserStatus::Active])->save();

        return back()->with('success', __('User reactivated.'));
    }

    public function resetPassword(User $user): RedirectResponse
    {
        $status = Password::sendResetLink(['email' => $user->email]);
        activity()->performedOn($user)->log('password reset sent');

        return back()->with('success', __($status));
    }

    public function resetTwoFactor(User $user): RedirectResponse
    {
        $user->forceFill(['two_factor_secret' => null, 'two_factor_recovery_codes' => null, 'two_factor_confirmed_at' => null])->save();
        // Security keys are a second factor too: a lost key is the usual reason for the reset.
        $user->passkeys()->delete();
        activity()->performedOn($user)->log('two-factor reset');

        return back()->with('success', __('Two-factor authentication reset.'));
    }
}
