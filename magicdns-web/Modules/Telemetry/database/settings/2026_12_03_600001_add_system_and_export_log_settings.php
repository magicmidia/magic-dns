<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

/**
 * docs/16 C24 (system log retention) and C38 (sensitive reads, log export).
 */
return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('logs.system_retention_days', 30);
        $this->migrator->add('logs.log_sensitive_reads', false);
        $this->migrator->add('logs.export_enabled', false);
        $this->migrator->add('logs.export_destination', 'syslog_tls');
        $this->migrator->add('logs.export_address', '');
        $this->migrator->add('logs.export_format', 'rfc5424');
        $this->migrator->add('logs.export_streams', ['audit', 'access']);
        $this->migrator->add('logs.export_cursors', []);
    }
};
