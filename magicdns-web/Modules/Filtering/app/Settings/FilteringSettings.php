<?php

declare(strict_types=1);

namespace Modules\Filtering\Settings;

use Spatie\LaravelSettings\Settings;

class FilteringSettings extends Settings
{
    /** Bundle `default_block_mode` (docs/10 §3): zero_ip | nxdomain | refused | custom_ip. */
    public string $default_block_mode;

    /** Answers of `custom_ip` when no policy sets its own (docs/16 C13). */
    public ?string $default_block_ipv4;

    public ?string $default_block_ipv6;

    /** RPZ zone exported from the bundle to BIND9/Recursor (docs/16 C8). */
    public string $rpz_zone_name;

    public static function group(): string
    {
        return 'filtering';
    }
}
