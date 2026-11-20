<?php

declare(strict_types=1);

namespace Modules\Zones\Database\Seeders;

use Illuminate\Database\Seeder;
use Modules\Zones\Models\View;

class ZonesDatabaseSeeder extends Seeder
{
    public function run(): void
    {
        View::default();
    }
}
