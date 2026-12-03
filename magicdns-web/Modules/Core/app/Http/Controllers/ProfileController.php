<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Laravel\Passkeys\Passkey;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Resources\ActivityResource;
use Modules\Core\Models\Activity;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\Sessions;
use Modules\Core\Support\TeamAccess;

/**
 * My profile (docs/16 C28, M-PERFIL): data, security, preferences, sessions, tokens and own activity.
 */
final class ProfileController
{
    public function show(Request $request, SecuritySettings $security): Response
    {
        /** @var User $user */
        $user = $request->user();

        return Inertia::render('Core::Profile', [
            'twoFactorPending' => $user->two_factor_secret !== null && $user->two_factor_confirmed_at === null,
            // two_factor_required | password_expired: why EnforcePanelAccess sent the user here.
            'compliance' => $request->session()->get('compliance'),
            'profile' => [
                ...$user->only(['name', 'email', 'phone', 'job_title', 'alternate_email']),
                'teams' => $user->teams()->pluck('name'),
                'auth_method' => $user->auth_method->value,
                'password_changed_at' => $user->password_changed_at?->toIso8601String(),
            ],
            'preferences' => PreferencesController::of($user),
            'passwordPolicy' => [
                'min_length' => $security->password_min_length,
                'history' => $security->password_history,
                'expiry_days' => $security->password_expiry_days,
                'uncompromised' => $security->password_uncompromised,
            ],
            'securityKeys' => $user->passkeys()->latest()->get()->map(fn (Passkey $key): array => [
                'id' => $key->getKey(),
                'name' => $key->name,
                'authenticator' => $key->authenticator,
                'last_used_at' => $key->last_used_at?->toIso8601String(),
                'created_at' => $key->created_at?->toIso8601String(),
            ])->values(),
            'sessions' => Sessions::of($user, $request->session()->getId()),
            // shortcut: zone names read from Zones' table directly (display only).
            'favorites' => DB::table('user_favorite_zones')->join('zones', 'zones.id', '=', 'user_favorite_zones.zone_id')
                ->where('user_favorite_zones.user_id', $user->getKey())->orderBy('zones.name')->get(['zones.id', 'zones.name']),
            'activity' => ActivityResource::collection(
                Activity::query()->with('causer')->where('causer_id', $user->getKey())->latest('id')->limit(50)->get()
            )->resolve($request),
            ...ApiTokenController::props($user),
        ]);
    }

    public function update(Request $request): RedirectResponse
    {
        $data = $request->validate([
            'phone' => ['nullable', 'string', 'max:40'],
            'job_title' => ['nullable', 'string', 'max:100'],
            'alternate_email' => ['nullable', 'email', 'max:255'],
        ]);
        /** @var User $user */
        $user = $request->user();
        $user->fill($data)->save();

        return back()->with('success', __('Profile saved.'));
    }

    /**
     * ZonePicker source (favorites, token zones, a user's direct zones): zones the signed-in user may view.
     */
    public function zones(Request $request, ZoneSearch $zones): JsonResponse
    {
        $data = $request->validate(['q' => ['nullable', 'string', 'max:253']]);
        /** @var User $user */
        $user = $request->user();

        return response()->json([
            'zones' => $user->can(Permission::ZonesView->value) ? $zones->search($user, trim((string) ($data['q'] ?? '')), 50) : [],
        ]);
    }

    public function favorite(Request $request): RedirectResponse
    {
        // shortcut: validates against Zones' table directly (no Zones read contract for existence).
        $data = $request->validate(['zone_id' => ['required', 'string', Rule::exists('zones', 'id')]]);
        /** @var User $user */
        $user = $request->user();
        $visible = DB::table('zones')->where('id', $data['zone_id'])
            ->tap(fn ($q) => TeamAccess::constrainZones($q, $user, Permission::ZonesView, 'zones.id'))->exists();
        abort_unless($visible, 404);

        DB::table('user_favorite_zones')->insertOrIgnore(['user_id' => $user->getKey(), 'zone_id' => $data['zone_id'], 'created_at' => now()]);

        return back();
    }

    public function unfavorite(Request $request, string $zone): RedirectResponse
    {
        DB::table('user_favorite_zones')->where('user_id', $request->user()?->getKey())->where('zone_id', $zone)->delete();

        return back();
    }
}
