<?php

declare(strict_types=1);

namespace Modules\Zones\Settings;

use Spatie\LaravelSettings\Settings;

class TransferSettings extends Settings
{
    /** RFC 9432 catalog zone (docs/16 C7). */
    public bool $catalog_enabled;

    public string $catalog_zone_name;

    /** @var list<string> CIDRs allowed to transfer the catalog */
    public array $default_allow;

    /** @var list<string> */
    public array $also_notify;

    /** TSIG key (tsig_keys.id) required for the catalog transfer; null = none. */
    public ?string $default_tsig_key_id;

    public static function group(): string
    {
        return 'transfer';
    }
}
