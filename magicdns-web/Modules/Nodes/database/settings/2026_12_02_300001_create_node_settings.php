<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('nodes.release_base_url', 'https://github.com/magicdns/magicdns/releases/download');
    }
};
