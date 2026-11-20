<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\PiHole;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;

/**
 * One Pi-hole v6 API session (`POST /api/auth` with the web or app password → `X-FTL-SID`), opened lazily and closed
 * by PiHoleDriver after each operation: Pi-hole caps concurrent sessions, so none is left behind. A 401 in the middle
 * (session expired) logs in again once.
 */
final class PiHoleSession
{
    private ?string $sid = null;

    private bool $open = false;

    public function __construct(private readonly DriverConnection $connection) {}

    /**
     * @param  array<string, mixed>|null  $body
     * @return array<string, mixed>
     *
     * @throws DriverException
     */
    public function json(string $method, string $path, ?array $body = null, bool $allowMissing = false, ?int $timeout = null): array
    {
        if (! $this->open) {
            $this->login();
        }

        $call = fn (): Response => $this->client($timeout)->send($method, $path, $body === null ? [] : ['json' => $body]);

        return (array) DriverHttp::send(function () use ($call): Response {
            $response = $call();
            if ($response->status() === 401) {
                $this->login();
                $response = $call();
            }

            return $response;
        }, $allowMissing)->json();
    }

    public function close(): void
    {
        if ($this->sid !== null) {
            try {
                DriverHttp::send(fn () => $this->client()->delete('/auth'));
            } catch (DriverException) {
                // Best effort: an unclosed session expires on its own (webserver.session.timeout).
            }
        }
        $this->sid = null;
        $this->open = false;
    }

    /**
     * @throws DriverException
     */
    private function login(): void
    {
        $this->sid = null;
        $session = DriverHttp::send(fn () => $this->client()->post('/auth', ['password' => (string) $this->connection->credential('password', '')]))->json('session');

        if (! is_array($session) || ! ($session['valid'] ?? false)) {
            throw new DriverException(__('Pi-hole refused the password.'), retryable: false);
        }

        // No sid = Pi-hole without a password: requests need no header.
        $this->sid = isset($session['sid']) ? (string) $session['sid'] : null;
        $this->open = true;
    }

    private function client(?int $timeout = null): PendingRequest
    {
        return DriverHttp::client($this->connection, '/api', $this->sid === null ? [] : ['X-FTL-SID' => $this->sid])
            ->when($timeout !== null, fn (PendingRequest $r) => $r->timeout((int) $timeout));
    }
}
