<?php

declare(strict_types=1);

namespace Modules\Core\Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;
use Modules\Core\Enums\Role;

/**
 * Local-only test accounts (never seeded outside APP_ENV=local). Password for all: magicdns-dev-password
 */
class DevUserSeeder extends Seeder
{
    public const PASSWORD = 'magicdns-dev-password';

    public function run(): void
    {
        foreach (Role::cases() as $role) {
            User::query()->firstOrCreate(
                ['email' => "{$role->value}@magicdns.test"],
                ['name' => ucfirst($role->value), 'password' => self::PASSWORD],
            )->syncRoles($role->value);
        }
    }
}
