<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Modules\Core\Settings\GeneralSettings;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Sends every page to the setup wizard (docs/16 C20) while the instance is not installed and has no account yet.
 */
final class RedirectToSetup
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->is('setup', 'setup/*') && ! self::installed() && ! self::hasUsers()) {
            return redirect('/setup');
        }

        return $next($request);
    }

    public static function hasUsers(): bool
    {
        try {
            return User::query()->exists();
        } catch (Throwable) {
            return false;
        }
    }

    public static function installed(): bool
    {
        try {
            return app(GeneralSettings::class)->installed;
        } catch (Throwable) {
            return false;
        }
    }
}
