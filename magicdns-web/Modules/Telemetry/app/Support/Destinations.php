<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Closure;
use Illuminate\Http\Client\PendingRequest;
use InvalidArgumentException;
use Modules\Filtering\Support\PublicUrl;
use Modules\Telemetry\Settings\TelemetrySettings;

/**
 * "Allow internal destinations" (TelemetrySettings, decision of Onda 12) for webhooks, notification channels,
 * integrations and the log export: when off, destinations must resolve to public addresses only, checked on save and
 * on every send, with the connection pinned to the checked address (no DNS rebinding in between).
 */
final class Destinations
{
    public static function internalAllowed(): bool
    {
        return app(TelemetrySettings::class)->allow_internal_destinations;
    }

    /**
     * Validation: null = acceptable, else the user-facing reason. $address is a URL, or [scheme://]host:port.
     */
    public static function reject(?string $address): ?string
    {
        if ($address === null || $address === '' || self::internalAllowed()) {
            return null;
        }
        try {
            self::resolve($address);

            return null;
        } catch (InvalidArgumentException $e) {
            return $e->getMessage();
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
        $target = self::resolve($url);
        $ip = str_contains($target['ip'], ':') ? "[{$target['ip']}]" : $target['ip'];

        return $request->withOptions(['curl' => [CURLOPT_RESOLVE => ["{$target['host']}:{$target['port']}:{$ip}"]]]);
    }

    /**
     * Send time for socket destinations (syslog): the public IP to connect to, or null when internal ones are allowed.
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    public static function publicIp(string $address): ?string
    {
        return self::internalAllowed() ? null : self::resolve($address)['ip'];
    }

    /**
     * @return array{host: string, port: int, ip: string}
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    private static function resolve(string $address): array
    {
        // [scheme://]host:port (syslog) is checked as an http URL: only the host and port matter.
        $url = preg_match('#^https?://#i', $address) === 1 ? $address : 'http://'.preg_replace('#^[a-z]+://#i', '', $address);
        try {
            return PublicUrl::resolve($url);
        } catch (InvalidArgumentException $e) {
            throw new InvalidArgumentException(__('The destination must be a public address (internal destinations are disabled).'), previous: $e);
        }
    }
}
