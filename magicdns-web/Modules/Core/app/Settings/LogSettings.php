<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Spatie\LaravelSettings\Settings;

class LogSettings extends Settings
{
    /** Hash-chain new activity_log rows (docs/16 C12). */
    public bool $audit_hash_chain;

    /** Days of activity_log kept by the retention job (the only writer allowed past the immutability trigger). */
    public int $audit_retention_days;

    public static function group(): string
    {
        return 'logs';
    }
}
