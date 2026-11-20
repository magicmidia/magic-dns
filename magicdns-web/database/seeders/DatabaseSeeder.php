<?php

declare(strict_types=1);

namespace Database\Seeders;

use Illuminate\Database\Seeder;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Database\Seeders\DevUserSeeder;
use Modules\Zones\Database\Seeders\ZonesDatabaseSeeder;

class DatabaseSeeder extends Seeder
{
    /**
     * Reference data only (roles, permissions, default view). Users: `php artisan magicdns:user:create`.
     */
    public function run(): void
    {
        $this->call([CoreDatabaseSeeder::class, ZonesDatabaseSeeder::class]);

        if (app()->isLocal()) {
            $this->call(DevUserSeeder::class);
        }
    }
}
