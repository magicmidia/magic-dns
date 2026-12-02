<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Spatie\LaravelSettings\Settings;

class SecuritySettings extends Settings
{
    /** General RFC 2136 switch (docs/16 C3): off = every forwarded UPDATE is REFUSED. */
    public bool $dynamic_update_enabled;

    /** TSIG keys not rotated for longer than this raise `tsig_rotation_due` (docs/16 C11). */
    public int $tsig_rotation_days;

    public static function group(): string
    {
        return 'security';
    }
}
