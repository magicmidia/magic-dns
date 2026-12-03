<?php

declare(strict_types=1);

namespace Modules\Zones\Settings;

use Spatie\LaravelSettings\Settings;

/**
 * Defaults of new zones and the checks run before publishing (docs/16 C34, M-CFG-ZONAS). The default record TTL stays
 * in GeneralSettings::default_ttl (edited on the same screen).
 */
class ZoneDefaultsSettings extends Settings
{
    public int $soa_refresh;

    public int $soa_retry;

    public int $soa_expire;

    public int $soa_minimum;

    /** '' = hostmaster@<zone>. */
    public string $soa_admin_email;

    /** TTL of the apex NS records created with the zone. */
    public int $ns_ttl;

    /** date (YYYYMMDDnn) | epoch | increment */
    public string $serial_format;

    /** @phpstan-var array<string, list<string>> default NS per zone class (external, internal, reverse); not `@var`: spatie cannot cast nested arrays */
    public array $default_ns;

    /** In-zone targets (CNAME/MX/NS/SRV/PTR) must exist. */
    public bool $validate_targets;

    /** No CNAME at the zone apex. */
    public bool $validate_cname_apex;

    /** TTL < 60 s is a warning. */
    public bool $warn_low_ttl;

    /** New zones start with publish_mode = manual. */
    public bool $two_step_publish;

    /** Critical zones publish only after a second user approves. */
    public bool $require_approval;

    public static function group(): string
    {
        return 'zone_defaults';
    }
}
