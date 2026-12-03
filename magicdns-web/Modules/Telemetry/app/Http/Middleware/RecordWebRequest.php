<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * Source `web` of the system logs (docs/16 C24): server errors, denied/throttled requests and slow requests of the
 * Control Plane itself. Successful requests are not recorded (the access log of the web server has them).
 */
final class RecordWebRequest
{
    private const int SLOW_MS = 2000;

    private const array DENIED = [401, 403, 419, 429];

    public function handle(Request $request, Closure $next): Response
    {
        $started = microtime(true);
        $response = $next($request);
        $status = $response->getStatusCode();
        $ms = (int) round((microtime(true) - $started) * 1000);

        $level = match (true) {
            $status >= 500 => 'error',
            in_array($status, self::DENIED, true) => 'warning',
            $ms >= self::SLOW_MS => 'notice',
            default => null,
        };
        if ($level !== null) {
            Log::channel('system')->log($level, sprintf('%s /%s → %d (%d ms)', $request->method(), ltrim($request->path(), '/'), $status, $ms), [
                'source' => 'web', 'status' => $status, 'duration_ms' => $ms, 'ip' => $request->ip(), 'user_id' => $request->user()?->getAuthIdentifier(),
            ]);
        }

        return $response;
    }
}
