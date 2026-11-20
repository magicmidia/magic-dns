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
}
