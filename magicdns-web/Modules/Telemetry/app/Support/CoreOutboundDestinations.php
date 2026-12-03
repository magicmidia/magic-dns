<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Illuminate\Http\Client\PendingRequest;
use Modules\Core\Contracts\OutboundDestinations;

/**
 * Core's outbound requests (update check) follow the same "allow internal destinations" switch.
 */
final class CoreOutboundDestinations implements OutboundDestinations
{
    public function pin(PendingRequest $request, string $url): PendingRequest
    {
        return Destinations::pin($request, $url);
    }
}
