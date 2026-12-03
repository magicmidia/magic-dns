<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * docs/16 C25: backups (local destination, daily at 03:00, 30 days, encrypted once a password is set).
 */
return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('backup.enabled', true);
        $this->migrator->add('backup.frequency', 'daily');
        $this->migrator->add('backup.retention_days', 30);
        $this->migrator->add('backup.destination', 'local');
        $this->migrator->add('backup.path', 'magicdns');
        $this->migrator->add('backup.s3', []);
        $this->migrator->add('backup.sftp', []);
        $this->migrator->addEncrypted('backup.destination_secret', null);
        $this->migrator->add('backup.encrypt', true);
        $this->migrator->addEncrypted('backup.password', null);
        $this->migrator->add('backup.include_keys', true);
        $this->migrator->add('backup.export_bind', true);
    }
};
