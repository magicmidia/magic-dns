<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Modules\Core\Settings\LogSettings;
use Symfony\Component\HttpFoundation\Response;

/**
 * `LogSettings.log_sensitive_reads` (docs/16 C38): a successful read of sensitive data (log/audit exports, backup
 * downloads) leaves an audit line with who, what and from where. Route alias `audit.read:<what>`.
 */
final class LogSensitiveRead
{
    public function handle(Request $request, Closure $next, string $what): Response
    {
        $response = $next($request);

        if ($response->isSuccessful() && rescue(fn (): bool => app(LogSettings::class)->log_sensitive_reads, false, false)) {
            activity('sensitive_read')->causedBy($request->user())
                ->withProperties(['what' => $what, 'path' => '/'.$request->path(), 'ip' => $request->ip()])
                ->log('sensitive data read');
        }

        return $response;
    }
}
