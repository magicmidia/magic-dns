<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\URL;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Runs before StartSession (docs/16 C23): idle session lifetime and forced HTTPS come from the settings.
 */
final class ApplySecuritySettings
{
    public function handle(Request $request, Closure $next): Response
    {
        try {
            config(['session.lifetime' => app(SecuritySettings::class)->session_lifetime_minutes]);
            if (app(GeneralSettings::class)->force_https) {
                URL::forceScheme('https');
            }
        } catch (Throwable) {
            // Settings not migrated yet (fresh install): framework defaults.
        }

        return $next($request);
    }
}
