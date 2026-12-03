<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

enum ZoneType: string
{
    case Native = 'native';
    /** Input alias only (docs/16 C1): normalized to native with transfer enabled; never stored. */
    case Master = 'master';
    case Slave = 'slave';
    case Forward = 'forward';
    case Stub = 'stub';
    /** RFC 9432 catalog (docs/16 C7): maintained by CompileCatalogZoneAction, never created nor edited by hand. */
    case Catalog = 'catalog';

    /**
     * Column holding the upstream destinations (docs/09), or null for zones that serve their own records.
     */
    public function destinationsColumn(): ?string
    {
        return match ($this) {
            self::Forward => 'forwarders',
            self::Stub, self::Slave => 'masters',
            default => null,
        };
    }
}
