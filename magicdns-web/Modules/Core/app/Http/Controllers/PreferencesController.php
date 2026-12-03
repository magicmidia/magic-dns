<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Modules\Core\Contracts\ClusterScope;

/**
 * The signed-in user's preferences (docs/16 C14, C28), merged into `users.preferences`; send only what changes.
 */
final class PreferencesController
{
    /** Defaults of every preference key (Profile → Preferences/Security). */
    public const array DEFAULTS = [
        'cluster_id' => null,
        'theme' => null, // null = GeneralSettings.default_theme
        'density' => 'comfortable',
        'home' => '/',
        'rows_per_page' => 50,
        'locale' => null,
        'timezone' => null,
        'date_format' => 'dd/MM/yyyy HH:mm',
        'security_alerts' => true,
        'two_factor_new_device_only' => false,
        'notify_weekly_digest' => false,
        'notify_favorite_failures' => true,
        'notify_approval_requests' => true,
        'notify_browser' => false,
    ];

    /**
     * @return array<string, mixed>
     */
    public static function of(User $user): array
    {
        return [...self::DEFAULTS, ...array_intersect_key($user->preferences ?? [], self::DEFAULTS)];
    }

    /**
     * Where the user lands after signing in: the "home screen" preference.
     */
    public static function home(User $user): string
    {
        return (string) self::of($user)['home'];
    }

    /**
     * Default page size of the panel's paginated lists (zones, audit, access log): the "rows per page" preference.
     */
    public static function rowsPerPage(?User $user): int
    {
        return (int) ($user === null ? self::DEFAULTS['rows_per_page'] : self::of($user)['rows_per_page']);
    }

    public function update(Request $request, ClusterScope $clusters): RedirectResponse
    {
        $data = $request->validate([
            'cluster_id' => ['sometimes', 'nullable', 'string', 'max:26'],
            'theme' => ['sometimes', 'nullable', Rule::in(['light', 'dark', 'system'])],
            'density' => ['sometimes', Rule::in(['comfortable', 'compact'])],
            'home' => ['sometimes', 'string', 'max:100', 'regex:#^/[A-Za-z0-9/_-]*$#'],
            'rows_per_page' => ['sometimes', 'integer', Rule::in([25, 50, 100, 200])],
            'locale' => ['sometimes', 'nullable', Rule::in(['pt_BR', 'en'])],
            'timezone' => ['sometimes', 'nullable', 'timezone:all'],
            'date_format' => ['sometimes', 'string', 'max:40'],
            'security_alerts' => ['sometimes', 'boolean'],
            'two_factor_new_device_only' => ['sometimes', 'boolean'],
            'notify_weekly_digest' => ['sometimes', 'boolean'],
            'notify_favorite_failures' => ['sometimes', 'boolean'],
            'notify_approval_requests' => ['sometimes', 'boolean'],
            'notify_browser' => ['sometimes', 'boolean'],
        ]);
        /** @var User $user */
        $user = $request->user();

        if (array_key_exists('cluster_id', $data)) {
            // 403 for a cluster outside the user's scope; null/'' = all clusters.
            $data['cluster_id'] = $clusters->selected($user, (string) ($data['cluster_id'] ?? ''), usePreference: false);
        }
        foreach (['security_alerts', 'two_factor_new_device_only', 'notify_weekly_digest', 'notify_favorite_failures', 'notify_approval_requests', 'notify_browser'] as $flag) {
            if (array_key_exists($flag, $data)) {
                $data[$flag] = (bool) $data[$flag];
            }
        }

        $user->forceFill(['preferences' => [...($user->preferences ?? []), ...$data]])->save();

        return back();
    }
}
