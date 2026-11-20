<?php

declare(strict_types=1);

namespace Modules\Drivers\Support;

use Closure;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Modules\Drivers\Data\CredentialField;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Shared HTTP plumbing for REST engines (PowerDNS, AdGuard, Pi-hole): 5 s timeouts, TLS verified unless the node's
 * `insecure_tls` credential is on, no redirects, and failures turned into DriverException with a safe message.
 * SSRF hardening (docs/13 §2): private/loopback servers are the normal case, but link-local/cloud-metadata
 * addresses and userinfo in the endpoint are refused, at validation and again right before connecting.
 */
final class DriverHttp
{
    /**
     * Link-local (incl. 169.254.169.254 metadata) and AWS's IPv6 metadata address.
     */
    public const array BLOCKED_RANGES = ['169.254.0.0/16', 'fe80::/10', 'fd00:ec2::254/128'];

    private const string USERINFO_REFUSED = 'The endpoint URL cannot contain a user or password: use the credential fields.';

    /**
     * @param  array<string, string>  $headers
     */
    public static function client(DriverConnection $connection, string $basePath = '', array $headers = []): PendingRequest
    {
        $timeout = (int) config('drivers.http_timeout', 5);
        $endpoint = (string) $connection->endpoint;
        $parts = (array) parse_url($endpoint);
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new DriverException(__(self::USERINFO_REFUSED), retryable: false);
        }

        $options = ['verify' => ! (bool) $connection->credential('insecure_tls', false)];
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        $ip = self::safeHost($host);
        if ($ip !== $host) {
            // Pinned to the checked address: no DNS rebinding between the check and the connection.
            $port = (int) ($parts['port'] ?? (strtolower((string) ($parts['scheme'] ?? '')) === 'https' ? 443 : 80));
            $options['curl'] = [CURLOPT_RESOLVE => ["{$host}:{$port}:".(str_contains($ip, ':') ? "[{$ip}]" : $ip)]];
        }

        return Http::baseUrl(rtrim($endpoint, '/').$basePath)
            ->timeout($timeout)
            ->connectTimeout($timeout)
            ->withoutRedirecting()
            ->acceptJson()
            ->withHeaders($headers)
            ->withOptions($options);
    }

    /**
     * Why an endpoint URL is refused (userinfo, link-local/metadata host), or null. Used by the credential form
     * rules and by client().
     */
    public static function endpointError(string $url): ?string
    {
        $parts = parse_url($url);
        if ($parts === false) {
            return null; // the `url` rule reports it
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return __(self::USERINFO_REFUSED);
        }

        try {
            self::safeHost(strtolower(trim((string) ($parts['host'] ?? ''), '[]')));
        } catch (DriverException $e) {
            return $e->getMessage();
        }

        return null;
    }

    /**
     * $host (IP or name) → the address to connect to; refused when it is or resolves to a link-local/metadata
     * address. An unresolvable name comes back unchanged (the connection then fails normally).
     *
     * @throws DriverException
     */
    public static function safeHost(string $host): string
    {
        if ($host === '') {
            return $host;
        }

        // `fe80::1%eth0`: the zone id does not change which address is reached.
        $literal = explode('%', $host)[0];
        $ips = filter_var($literal, FILTER_VALIDATE_IP) !== false
            ? [$literal]
            : [...(gethostbynamel($host) ?: []), ...array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6')];

        foreach ($ips as $ip) {
            if (self::isBlocked((string) $ip)) {
                throw new DriverException(__('The endpoint :host points to a link-local/metadata address (:ip), which is not allowed.', ['host' => $host, 'ip' => (string) $ip]), retryable: false);
            }
        }

        return $ips === [] || $ips[0] === $literal ? $host : (string) $ips[0];
    }

    public static function isBlocked(string $ip): bool
    {
        // ::ffff:a.b.c.d reaches the IPv4 address: judge that one.
        $bin = @inet_pton($ip);
        if (is_string($bin) && strlen($bin) === 16 && str_starts_with(bin2hex($bin), '00000000000000000000ffff')) {
            $ip = (string) inet_ntop(substr($bin, 12));
        }

        return IpUtils::checkIp($ip, self::BLOCKED_RANGES);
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

        // The body never reaches user-visible errors (SSRF: it could be any internal service's answer).
        Log::debug('Driver HTTP error response', ['status' => $response->status(), 'body' => Str::limit($response->body(), 2000)]);

        throw new DriverException(
            __('HTTP :status: :error', ['status' => (string) $response->status(), 'error' => $response->reason()]),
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
