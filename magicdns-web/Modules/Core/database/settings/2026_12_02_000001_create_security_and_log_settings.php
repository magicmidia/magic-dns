<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('security.dynamic_update_enabled', true);
        $this->migrator->add('security.tsig_rotation_days', 180);
        $this->migrator->add('logs.audit_hash_chain', true);
        $this->migrator->add('logs.audit_retention_days', 365);
    }
};
