<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        // An instance that already has accounts was installed before the wizard existed (docs/16 C20).
        $this->migrator->add('general.installed', Schema::hasTable('users') && DB::table('users')->exists());
        $this->migrator->add('general.public_url', null);
        $this->migrator->add('general.environment', 'production');
        $this->migrator->add('general.timezone', 'America/Sao_Paulo');
        $this->migrator->add('general.locale', 'pt_BR');
        $this->migrator->add('general.default_theme', 'system');
        $this->migrator->add('general.force_https', false);
        $this->migrator->add('general.telemetry_enabled', false);
        $this->migrator->add('general.instance_id', (string) Str::uuid());

        $this->migrator->add('security.session_lifetime_minutes', 120);
        $this->migrator->add('security.login_max_attempts', 5);
        $this->migrator->add('security.lockout_minutes', 1);
        $this->migrator->add('security.allowed_networks', []);
        $this->migrator->add('security.require_two_factor', false);
        $this->migrator->add('security.maintenance_mode', false);
        $this->migrator->add('security.password_min_length', 12);
        $this->migrator->add('security.password_history', 0);
        $this->migrator->add('security.password_expiry_days', 0);
        $this->migrator->add('security.password_uncompromised', false);

        $this->migrator->add('sso.enabled', false);
        $this->migrator->add('sso.idp_metadata_url', null);
        $this->migrator->add('sso.groups_attribute', 'groups');
        $this->migrator->add('sso.group_roles', []);
        $this->migrator->add('sso.sso_required', false);

        $this->migrator->add('notifications.events', [
            'replication_failed' => true, 'node_down' => true, 'expiring' => true, 'suspicious_login' => true, 'zone_changed' => false,
        ]);
        $this->migrator->add('notifications.expiry_lead_days', [14, 3]);
        $this->migrator->add('notifications.alert_email', null);
        $this->migrator->add('notifications.webhook_url', null);
        $this->migrator->add('notifications.mute_minutes', 30);
    }
};
