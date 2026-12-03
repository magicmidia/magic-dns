<?php

declare(strict_types=1);

use App\Models\User;
use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Support\Dialect;
use Tests\TestCase;

pest()->extend(TestCase::class)
    ->use(RefreshDatabase::class)
    // An installed instance, as after the setup wizard (docs/16 C20); SetupTest reopens it.
    ->beforeEach(function () {
        $this->seed(CoreDatabaseSeeder::class);
        tap(app(GeneralSettings::class), fn (GeneralSettings $s) => $s->installed = true)->save();
    })
    ->in('Feature', '../Modules/*/tests/Feature');

/**
 * A persisted user holding the given role.
 */
function userWithRole(Role $role): User
{
    return tap(User::factory()->create(), fn (User $u) => $u->assignRole($role->value));
}

/**
 * Next requests carry a fresh Sanctum bearer token of $user with the given abilities.
 *
 * @param  list<string>  $abilities
 */
function apiAs(User $user, array $abilities): TestCase
{
    // Guards cache the resolved user between requests of one test.
    app('auth')->forgetGuards();

    return test()->withToken($user->createToken('test', $abilities)->plainTextToken);
}

/**
 * `logged_at` for a raw query_logs INSERT: ISO-8601 UTC on PostgreSQL (timestamptz), `Y-m-d H:i:s.u` UTC on
 * MySQL/SQLite, whose DATETIME/text column rejects or mis-sorts the `Z` form.
 */
function queryLogTime(CarbonInterface|string $at): string
{
    $at = CarbonImmutable::parse($at)->utc();

    return Dialect::isPgsql() ? $at->format('Y-m-d\TH:i:s.u\Z') : $at->format('Y-m-d H:i:s.u');
}
