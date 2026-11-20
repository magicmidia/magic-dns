<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Response;

/**
 * Browser hardening for the web UI: nonce-based CSP (Vite build or dev server), Reverb websocket, no framing.
 */
final class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        // Before the view renders: @vite then stamps the nonce on its tags.
        $nonce = Vite::useCspNonce();

        /** @var Response $response */
        $response = $next($request);

        $headers = $response->headers;
        $headers->set('X-Content-Type-Options', 'nosniff');
        $headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $headers->set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
        if ($request->isSecure()) {
            $headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }

        // shortcut: Horizon's dashboard (external font, own inline assets) and debug error pages run without CSP.
        $horizon = trim((string) config('horizon.path', 'horizon'), '/');
        if (! $request->is($horizon, $horizon.'/*') && ! (config('app.debug') && $response->getStatusCode() >= 500)) {
            $headers->set('Content-Security-Policy', $this->policy($nonce, $request->is('docs/api')));
        }

        return $response;
    }

    private function policy(string $nonce, bool $apiDocs = false): string
    {
        // Scramble's /docs/api page: Stoplight Elements from unpkg plus an inline bootstrap script without a nonce.
        $scripts = $apiDocs ? ["'self'", "'unsafe-inline'", 'https://unpkg.com'] : ["'self'", "'nonce-{$nonce}'"];
        // Inline style attributes (Vue bindings, Inertia progress bar, Vite dev CSS injection) cannot carry a nonce.
        $styles = $apiDocs ? ["'self'", "'unsafe-inline'", 'https://unpkg.com'] : ["'self'", "'unsafe-inline'"];
        $connect = ["'self'"];

        if (Vite::isRunningHot()) {
            $dev = rtrim(trim((string) file_get_contents(Vite::hotFile())), '/');
            $scripts[] = $styles[] = $connect[] = $dev;
            $connect[] = preg_replace('#^http#', 'ws', $dev);
        }

        $reverb = (array) config('broadcasting.connections.reverb.options', []);
        if (config('broadcasting.default') === 'reverb' && ! empty($reverb['host'])) {
            $tls = ($reverb['scheme'] ?? 'https') === 'https';
            $hostPort = $reverb['host'].':'.($reverb['port'] ?? ($tls ? 443 : 80));
            // pusher-js falls back from ws to wss on the same host:port when TLS is not forced.
            $connect[] = $tls ? "wss://{$hostPort}" : "ws://{$hostPort} wss://{$hostPort}";
        }

        return implode('; ', [
            "default-src 'self'",
            'script-src '.implode(' ', $scripts),
            'style-src '.implode(' ', $styles),
            'connect-src '.implode(' ', $connect),
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ]);
    }
}
