<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('general.organization_name', 'MagicDNS');
        $this->migrator->add('general.default_ttl', 300);
    }
};
