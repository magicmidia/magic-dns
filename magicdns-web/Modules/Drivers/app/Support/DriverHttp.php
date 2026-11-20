<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use Closure;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Modules\Drivers\Data\CredentialField;

/**
 * Shared HTTP plumbing for REST engines (PowerDNS, AdGuard, Pi-hole): 5 s timeouts, TLS verified unless the node's
 * `insecure_tls` credential is on, and failures turned into DriverException with a safe message.
 */
final class DriverHttp
{
    /**
     * @param  array<string, string>  $headers
     */
    public static function client(DriverConnection $connection, string $basePath = '', array $headers = []): PendingRequest
    {
        $timeout = (int) config('drivers.http_timeout', 5);

        return Http::baseUrl(rtrim((string) $connection->endpoint, '/').$basePath)
            ->timeout($timeout)
            ->connectTimeout($timeout)
            ->acceptJson()
            ->withHeaders($headers)
            ->withOptions(['verify' => ! (bool) $connection->credential('insecure_tls', false)]);
    }

    /**
     * Runs one request; connection errors and non-2xx answers become DriverException. A missing resource (isMissing)
     * is returned instead when $allowMissing.
     *
     * @param  Closure(): Response  $request
     */
    public static function send(Closure $request, bool $allowMissing = false): Response
    {
        try {
            $response = $request();
        } catch (ConnectionException $e) {
            // Guzzle messages carry only the URL (no headers), safe to keep.
            throw new DriverException(__('Connection failed: :error', ['error' => Str::limit($e->getMessage(), 200)]));
        }

        if ($response->successful() || ($allowMissing && self::isMissing($response))) {
            return $response;
        }

        // PowerDNS: {"error": "..."}; Pi-hole: {"error": {"message", "hint"}}; AdGuard: plain text.
        $error = $response->json('error.message') ?? $response->json('error') ?? $response->json('message') ?? Str::limit(trim(strip_tags($response->body())), 200);
        if (is_string($error) && is_string($hint = $response->json('error.hint')) && $hint !== '') {
            $error .= ' ('.Str::limit($hint, 120).')';
        }

        throw new DriverException(
            __('HTTP :status: :error', ['status' => (string) $response->status(), 'error' => is_string($error) ? $error : '']),
            // Bad request / auth errors will not fix themselves; server errors and rate limits may.
            retryable: $response->serverError() || $response->status() === 429,
        );
    }

    /**
     * 404, or PowerDNS Recursor's 422 "Could not find domain" for an unknown zone.
     */
    public static function isMissing(Response $response): bool
    {
        return $response->notFound() || ($response->status() === 422 && str_starts_with((string) $response->json('error'), 'Could not find'));
    }

    /**
     * Milliseconds since $start (hrtime).
     */
    public static function elapsedMs(int $start): int
    {
        return (int) round((hrtime(true) - $start) / 1_000_000);
    }

    public static function endpointField(string $placeholder): CredentialField
    {
        return new CredentialField('endpoint', 'url', 'driver.field.endpoint', required: true, help: 'driver.field.endpoint.help', placeholder: $placeholder);
    }

    public static function insecureTlsField(): CredentialField
    {
        return new CredentialField('insecure_tls', 'checkbox', 'driver.field.insecure_tls', help: 'driver.field.insecure_tls.help', default: false);
    }
}
