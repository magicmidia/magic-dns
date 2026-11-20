<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Spatie\LaravelSettings\Settings;

class GeneralSettings extends Settings
{
    public string $organization_name;

    /** Default TTL (seconds) offered for new records. */
    public int $default_ttl;

    public static function group(): string
    {
        return 'general';
    }
}
