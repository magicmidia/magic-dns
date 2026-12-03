<?php

declare(strict_types=1);

namespace Modules\Zones\Settings;

use Spatie\LaravelSettings\Settings;

class TransferSettings extends Settings
{
    /** RFC 9432 catalog zone (docs/16 C7). */
    public bool $catalog_enabled;

    public string $catalog_zone_name;

    /** @var list<string> CIDRs allowed to transfer the catalog and every native zone without its own ACL (C31) */
    public array $default_allow;

    /** TSIG key (tsig_keys.id) for the catalog and every native zone without its own key; null = none. */
    public ?string $default_tsig_key_id;

    public static function group(): string
    {
        return 'transfer';
    }
}
