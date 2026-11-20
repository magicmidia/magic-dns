<?php

declare(strict_types=1);

namespace Modules\Nodes\Enums;

/**
 * `issuing` may still hold the previous certificate (renewal): the gateway keeps serving it meanwhile.
 */
enum TlsCertificateStatus: string
{
    case Pending = 'pending';
    case Issuing = 'issuing';
    case Valid = 'valid';
    case Failed = 'failed';
}
