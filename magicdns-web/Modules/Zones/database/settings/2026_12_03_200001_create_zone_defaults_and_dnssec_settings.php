<?php

declare(strict_types=1);

use Spatie\LaravelSettings\Migrations\SettingsMigration;

return new class extends SettingsMigration
{
    public function up(): void
    {
        $this->migrator->add('zone_defaults.soa_refresh', 3600);
        $this->migrator->add('zone_defaults.soa_retry', 600);
        $this->migrator->add('zone_defaults.soa_expire', 1209600);
        $this->migrator->add('zone_defaults.soa_minimum', 300);
        $this->migrator->add('zone_defaults.soa_admin_email', '');
        // Same as general.default_ttl: a second apex NS added with the default TTL must match the RRset (RFC 2181 §5.2).
        $this->migrator->add('zone_defaults.ns_ttl', 300);
        $this->migrator->add('zone_defaults.serial_format', 'date');
        $this->migrator->add('zone_defaults.default_ns', ['external' => [], 'internal' => [], 'reverse' => []]);
        $this->migrator->add('zone_defaults.validate_targets', true);
        $this->migrator->add('zone_defaults.validate_cname_apex', true);
        $this->migrator->add('zone_defaults.warn_low_ttl', true);
        $this->migrator->add('zone_defaults.two_step_publish', false);
        $this->migrator->add('zone_defaults.require_approval', true);

        // Same values as the gateway's built-in policy (behaviour before Onda 12).
        $this->migrator->add('dnssec.algorithm', 13);
        $this->migrator->add('dnssec.key_model', 'ksk_zsk');
        $this->migrator->add('dnssec.denial', 'nsec3');
        $this->migrator->add('dnssec.nsec3_iterations', 0);
        $this->migrator->add('dnssec.ds_digest', 2);
        $this->migrator->add('dnssec.signature_validity_days', 14);
        $this->migrator->add('dnssec.resign_before_days', 12);
        $this->migrator->add('dnssec.dnskey_ttl', 3600);
        $this->migrator->add('dnssec.zsk_rotation_days', 90);
        $this->migrator->add('dnssec.ksk_rotation_days', 365);
        $this->migrator->add('dnssec.zsk_method', 'pre_publish');
        $this->migrator->add('dnssec.ksk_method', 'double_ds');
        $this->migrator->add('dnssec.auto_rotate', true);
        $this->migrator->add('dnssec.publish_cds', false);
        $this->migrator->add('dnssec.wait_for_ds', false);
        $this->migrator->add('dnssec.sign_new_zones', false);
        $this->migrator->add('dnssec.key_storage', 'database');
    }
};
