<?php

declare(strict_types=1);

namespace Modules\Zones\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Raised after a TSIG key got a new secret (docs/16 C37): users of the key outside zones (the RPZ export of the filter
 * bundle) refresh what they publish.
 */
final class TsigKeyRotatedEvent
{
    use Dispatchable;

    public function __construct(public readonly string $keyId, public readonly string $name) {}
}
