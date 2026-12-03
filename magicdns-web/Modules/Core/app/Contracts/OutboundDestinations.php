<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

use Illuminate\Http\Client\PendingRequest;
use InvalidArgumentException;

/**
 * "Allow internal destinations" switch (implemented by Telemetry) for Core's own outbound requests.
 */
interface OutboundDestinations
{
    /**
     * Pins the request to the checked public address, unless internal destinations are allowed.
     *
     * @throws InvalidArgumentException when the URL is internal and internal destinations are off
     */
    public function pin(PendingRequest $request, string $url): PendingRequest;
}
