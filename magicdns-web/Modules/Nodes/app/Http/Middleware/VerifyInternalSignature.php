<?php

declare(strict_types=1);

namespace Modules\Nodes\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * HMAC-SHA256 over "<timestamp>\n<METHOD>\n<path>\n<raw body>" with a ±60 s window (docs/07 §1).
 */
final class VerifyInternalSignature
{
    public function handle(Request $request, Closure $next): Response
    {
        $secret = (string) config('services.magicdns_internal.secret');
        $timestamp = (string) $request->header('X-MagicDNS-Timestamp');
        $signature = strtolower((string) $request->header('X-MagicDNS-Signature'));

        // An unset or short secret rejects everything rather than accepting a guessable key.
        abort_if(strlen($secret) < 32 || ! ctype_digit($timestamp) || abs(time() - (int) $timestamp) > 60, 401);

        $payload = implode("\n", [$timestamp, $request->getMethod(), $request->getPathInfo(), $request->getContent()]);
        abort_unless(hash_equals(hash_hmac('sha256', $payload, $secret), $signature), 401);

        return $next($request);
    }
}
