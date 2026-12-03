<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use RuntimeException;

/**
 * Aborts an RFC 2136 UPDATE with an RCODE; the transaction rolls back every operation (ApplyDynamicUpdateAction).
 */
final class DynamicUpdateRefusal extends RuntimeException
{
    public function __construct(public readonly string $rcode, string $message)
    {
        parent::__construct($message);
    }
}
