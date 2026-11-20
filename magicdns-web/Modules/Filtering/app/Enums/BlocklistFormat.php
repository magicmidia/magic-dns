<?php

declare(strict_types=1);

namespace Modules\Filtering\Enums;

enum BlocklistFormat: string
{
    case Hosts = 'hosts';
    case Domains = 'domains';
    case Adblock = 'adblock';
    case Rpz = 'rpz';
}
