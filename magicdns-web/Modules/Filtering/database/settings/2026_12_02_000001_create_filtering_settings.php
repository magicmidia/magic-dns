<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('filtering.default_block_mode', (string) config('filtering.default_block_mode', 'zero_ip'));
        $this->migrator->add('filtering.default_block_ipv4', null);
        $this->migrator->add('filtering.default_block_ipv6', null);
        $this->migrator->add('filtering.rpz_zone_name', 'rpz.magicdns.');
    }
};
