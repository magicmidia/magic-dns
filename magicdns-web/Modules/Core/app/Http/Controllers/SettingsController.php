<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Role;
use Modules\Core\Support\Dialect;
use PDO;
use Spatie\LaravelSettings\Settings;

/**
 * Settings pages (docs/16 §5.2): `GET/PUT /settings/{group}` for every settings class registered in
 * config/settings.php that declares `public static function rules(): array` (the fields the panel may edit).
 * `GET/PUT /settings` keep editing the general group.
 */
final class SettingsController
{
    public function edit(): Response
    {
        return $this->show('general');
    }

    public function update(Request $request): RedirectResponse
    {
        return $this->save($request, 'general');
    }

    public function show(string $group): Response
    {
        $settings = self::resolve($group);

        return Inertia::render('Core::Settings', [
            'group' => $group,
            'groups' => self::groups(),
            'settings' => array_intersect_key($settings->toArray(), self::rules($settings)),
            ...self::extra($group),
        ]);
    }

    public function save(Request $request, string $group): RedirectResponse
    {
        $settings = self::resolve($group);
        $rules = self::rules($settings);
        // Top-level fields only (nested rules like `events.*` validate inside them).
        $validated = array_intersect_key($request->validate($rules), $rules);

        $settings->fill($validated)->save();
        activity()->withProperties(['group' => $group, 'fields' => array_keys($validated)])->log('settings updated');

        return back()->with('success', __('Settings saved.'));
    }

    /**
     * Extra props per group (read-only context the page shows next to the fields).
     *
     * @return array<string, mixed>
     */
    private static function extra(string $group): array
    {
        return match ($group) {
            // `roles`: targets of the IdP group → role map.
            'sso' => ['sp' => ['entity_id' => url('/sso/metadata'), 'acs_url' => url('/sso/acs'), 'metadata_url' => url('/sso/metadata')],
                'roles' => array_column(Role::cases(), 'value')],
            'security' => ['clientIp' => request()->ip()],
            // Active database and the PostgreSQL-only features it turns off (docs/16 §8.2, the wizard's list).
            'general' => ['database' => [
                'driver' => Dialect::driver(),
                'version' => rescue(fn (): string => (string) DB::connection()->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), null, false),
                'unavailable_features' => Dialect::isPgsql() ? [] : SetupController::PGSQL_ONLY,
            ]],
            default => [],
        };
    }

    /**
     * Validation rules of a settings class (its static `rules()`).
     *
     * @return array<string, mixed>
     */
    private static function rules(Settings $settings): array
    {
        /** @var array<string, mixed> $rules */
        $rules = call_user_func([$settings::class, 'rules']);

        return $rules;
    }

    /**
     * Groups served by `settings/{group}`.
     *
     * @return list<string>
     */
    public static function groups(): array
    {
        return array_keys(self::editable());
    }

    /**
     * @return array<string, class-string<Settings>>
     */
    private static function editable(): array
    {
        $groups = [];
        foreach ((array) config('settings.settings') as $class) {
            if (is_string($class) && class_exists($class) && is_subclass_of($class, Settings::class) && method_exists($class, 'rules')) {
                $groups[$class::group()] = $class;
            }
        }

        return $groups;
    }

    private static function resolve(string $group): Settings
    {
        $class = self::editable()[$group] ?? abort(404);

        return app($class);
    }
}
