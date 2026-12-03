<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('transfer.catalog_enabled', false);
        $this->migrator->add('transfer.catalog_zone_name', 'catalog.magicdns.');
        $this->migrator->add('transfer.default_allow', []);
        $this->migrator->add('transfer.also_notify', []);
        $this->migrator->add('transfer.default_tsig_key_id', null);
    }
};
