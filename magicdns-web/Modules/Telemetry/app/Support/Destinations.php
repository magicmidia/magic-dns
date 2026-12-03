<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Closure;
use Illuminate\Http\Client\PendingRequest;
use InvalidArgumentException;
use Modules\Filtering\Support\PublicUrl;
use Modules\Telemetry\Settings\TelemetrySettings;

/**
 * "Allow internal destinations" (TelemetrySettings, decision of Onda 12) for webhooks, notification channels and
 * integrations: when off, URLs must resolve to public addresses only, checked on save and on every send, with the
 * connection pinned to the checked address (no DNS rebinding in between).
 */
final class Destinations
{
    public static function internalAllowed(): bool
    {
        return app(TelemetrySettings::class)->allow_internal_destinations;
    }

    /**
     * Validation: null = acceptable, else the user-facing reason.
     */
    public static function reject(?string $url): ?string
    {
        if ($url === null || $url === '' || self::internalAllowed()) {
            return null;
        }
        try {
            PublicUrl::resolve($url);

            return null;
        } catch (InvalidArgumentException $e) {
            return __('Internal destinations are not allowed: :reason', ['reason' => $e->getMessage()]);
        }
    }

    /**
     * Validation rule wrapping reject().
     */
    public static function rule(): Closure
    {
        return function (string $attribute, mixed $value, Closure $fail): void {
            $reason = self::reject(is_string($value) ? $value : null);
            if ($reason !== null) {
                $fail($reason);
            }
        };
    }

    /**
     * Send time: pins the request to the checked public address.
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    public static function pin(PendingRequest $request, string $url): PendingRequest
    {
        if (self::internalAllowed()) {
            return $request;
        }
        try {
            $target = PublicUrl::resolve($url);
        } catch (InvalidArgumentException $e) {
            throw new InvalidArgumentException(__('Internal destinations are not allowed: :reason', ['reason' => $e->getMessage()]), previous: $e);
        }
        $ip = str_contains($target['ip'], ':') ? "[{$target['ip']}]" : $target['ip'];

        return $request->withOptions(['curl' => [CURLOPT_RESOLVE => ["{$target['host']}:{$target['port']}:{$ip}"]]]);
    }
}
