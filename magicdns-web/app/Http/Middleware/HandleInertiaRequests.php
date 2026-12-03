<?php

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Inertia\Middleware;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Support\IssueTracker;
use Modules\Core\Support\TeamAccess;
use Modules\Core\Support\UpdateCheck;
use Symfony\Component\HttpFoundation\Response;

class HandleInertiaRequests extends Middleware
{
    /**
     * The root template that's loaded on the first page visit.
     *
     * @see https://inertiajs.com/server-side-setup#root-template
     *
     * @var string
     */
    protected $rootView = 'app';

    /**
     * Determines the current asset version.
     *
     * @see https://inertiajs.com/asset-versioning
     */
    public function version(Request $request): ?string
    {
        return parent::version($request);
    }

    /**
     * Define the props that are shared by default.
     *
     * @see https://inertiajs.com/shared-data
     *
     * @return array<string, mixed>
     */
    /**
     * The signed-in user's language (docs/16 C28) before the controller runs; without one the instance default
     * (GeneralSettings.locale, applied at boot) stays.
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();
        $locale = $user instanceof User ? PreferencesController::of($user)['locale'] : null;
        if (is_string($locale) && $locale !== '') {
            app()->setLocale($locale);
        }

        return parent::handle($request, $next);
    }

    public function share(Request $request): array
    {
        $user = $request->user();
        // Settings may not be readable yet (setup before the migrations): the defaults stand in.
        $identity = rescue(fn (): array => (fn (GeneralSettings $g): array => [
            'organization' => $g->organization_name, 'environment' => $g->environment, 'timezone' => $g->timezone, 'default_theme' => $g->default_theme,
        ])(app(GeneralSettings::class)), ['organization' => config('app.name'), 'environment' => 'production', 'timezone' => null, 'default_theme' => 'system'], false);

        return [
            ...parent::share($request),
            // `update`: newer release from MAGICDNS_UPDATE_URL (footer notice), null otherwise. Instance identity and the
            // defaults of users without their own timezone/theme (Settings › Geral, docs/16 C23).
            'app' => [
                'name' => config('app.name'), 'version' => config('app.version'), 'update' => fn () => $user ? UpdateCheck::available() : null,
                ...$identity,
            ],
            'auth' => [
                'user' => $user ? [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'roles' => $user->getRoleNames(),
                    'two_factor_enabled' => $user->two_factor_confirmed_at !== null,
                    // theme, density, home, rows_per_page… (docs/16 C28)
                    'preferences' => PreferencesController::of($user),
                ] : null,
                // Global permissions plus the scoped ones some team grants (navigation only; resources are checked server-side).
                'permissions' => $user
                    ? $user->getAllPermissions()->pluck('name')->merge(TeamAccess::teamPermissions($user))->unique()->values()
                    : [],
            ],
            // Bell counter (docs/16 C39); live updates come on the user's private channel.
            'notifications' => fn () => $user ? ['unread' => $user->unreadNotifications()->count()] : null,
            // "Report a problem" (docs/16 C40): the button is hidden when no tracker URL is set.
            'support' => ['issue_tracker' => IssueTracker::enabled()],
            'flash' => [
                'success' => fn () => $request->session()->get('success'),
                'error' => fn () => $request->session()->get('error'),
                'status' => fn () => $request->session()->get('status'),
            ],
        ];
    }
}
