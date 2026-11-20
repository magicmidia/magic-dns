<?php

declare(strict_types=1);

namespace Modules\Zones\Enums;

enum ZoneType: string
{
    case Native = 'native';
    case Master = 'master';
    case Slave = 'slave';
    case Forward = 'forward';
    case Stub = 'stub';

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
