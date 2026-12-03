<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * /setup/* exists only while the instance is not installed and has no account (docs/16 C20); afterwards it is a 404,
 * so nobody can create a second admin through it (e.g. after magicdns:user:create on a pre-wizard install).
 */
final class EnsureSetupOpen
{
    public function handle(Request $request, Closure $next): Response
    {
        abort_if(RedirectToSetup::installed() || RedirectToSetup::hasUsers(), 404);

        return $next($request);
    }
}
