<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Enums\Role;
use Tests\TestCase;

pest()->extend(TestCase::class)
    ->use(RefreshDatabase::class)
    ->beforeEach(fn () => $this->seed(CoreDatabaseSeeder::class))
    ->in('Feature', '../Modules/*/tests/Feature');

/**
 * A persisted user holding the given role.
 */
function userWithRole(Role $role): User
{
    return tap(User::factory()->create(), fn (User $u) => $u->assignRole($role->value));
}
