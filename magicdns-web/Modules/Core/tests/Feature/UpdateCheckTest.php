<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Support\UpdateCheck;

it('checks MAGICDNS_UPDATE_URL only when set and enabled, and shows only newer versions', function () {
    Http::preventStrayRequests();
    config(['app.version' => '0.13.0', 'services.magicdns_updates.url' => '']);
    tap(app(GeneralSettings::class), fn (GeneralSettings $s) => $s->check_updates = true)->save();
    $admin = userWithRole(Role::Admin);

    // No URL: nothing leaves the server and Settings › Geral does not offer the switch.
    $this->artisan('magicdns:updates:check')->assertSuccessful();
    // Settings › Geral also shows the active database (docs/16 §8.2).
    $this->actingAs($admin)->get('/settings/general')->assertInertia(fn (AssertableInertia $p) => $p->missing('settings.check_updates')
        ->where('database.driver', DB::connection()->getDriverName())->whereType('database.version', 'string')
        // Only PostgreSQL has every feature; MySQL/SQLite list the PG-only ones they lack.
        ->where('database.unavailable_features', fn ($features): bool => (DB::connection()->getDriverName() === 'pgsql') === collect($features)->isEmpty()));

    config(['services.magicdns_updates.url' => 'https://updates.magicdns.test/latest.json']);
    Http::fakeSequence('updates.magicdns.test/*')
        ->push(['version' => '0.14.0', 'url' => 'https://magicdns.test/releases/0.14.0'])
        ->push(['version' => 'v0.13.0', 'url' => 'https://magicdns.test/releases/0.13.0'])
        ->pushStatus(503);

    $this->artisan('magicdns:updates:check')->assertSuccessful();
    $this->get('/settings/general')->assertInertia(fn (AssertableInertia $p) => $p
        ->where('app.update', ['version' => '0.14.0', 'url' => 'https://magicdns.test/releases/0.14.0'])
        ->where('settings.check_updates', true));

    $this->artisan('magicdns:updates:check')->assertSuccessful();
    expect(UpdateCheck::available())->toBeNull();

    // Unreachable: the last stored answer stays.
    $this->artisan('magicdns:updates:check')->assertFailed();
    expect(cache(UpdateCheck::CACHE)['version'])->toBe('0.13.0');

    // Switch off: no request, no notice.
    tap(app(GeneralSettings::class), fn (GeneralSettings $s) => $s->check_updates = false)->save();
    $this->artisan('magicdns:updates:check')->assertSuccessful();
    Http::assertSentCount(3);
});
