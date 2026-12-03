<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Modules\Core\Settings\SecuritySettings;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Maintenance mode of SecuritySettings (docs/16 C23): Web and API writes get 503; reads, the gateway
 * (`internal/*`, so DNS keeps working), sign-in/out and the switch itself stay available.
 */
final class BlockWritesInMaintenance
{
    private const array ALLOWED = [
        'internal/*', 'login', 'logout', 'two-factor-challenge', 'two-factor-challenge/*', 'user/confirm-password',
        'settings/security', 'setup', 'setup/*', 'sso/*',
    ];

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->isMethodSafe() && ! $request->is(...self::ALLOWED) && self::enabled()) {
            abort(503, __('The panel is in maintenance mode: changes are blocked.'));
        }

        return $next($request);
    }

    private static function enabled(): bool
    {
        try {
            return app(SecuritySettings::class)->maintenance_mode;
        } catch (Throwable) {
            return false;
        }
    }
}
