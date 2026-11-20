<?php

declare(strict_types=1);

namespace Modules\Nodes\Enums;

enum TlsCertificateSource: string
{
    case Acme = 'acme';
    case Custom = 'custom';
}
