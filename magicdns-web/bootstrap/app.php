<?php

use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\SecurityHeaders;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;
use Laravel\Sanctum\Http\Middleware\CheckAbilities;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        channels: __DIR__.'/../routes/channels.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        // Behind an ingress/load balancer that terminates TLS (docs/15): trust only the proxies listed in
        // TRUSTED_PROXIES (comma-separated IPs/CIDRs, or "*"); empty = trust none.
        $proxies = (string) env('TRUSTED_PROXIES', '');
        if ($proxies !== '') {
            $middleware->trustProxies(at: $proxies === '*' ? '*' : array_map('trim', explode(',', $proxies)));
        }
        $middleware->web(append: [
            SecurityHeaders::class,
            HandleInertiaRequests::class,
        ]);
        $middleware->alias(['abilities' => CheckAbilities::class]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // magic-dns-gateway and API clients (CLI, Terraform, CI) may omit Accept: application/json; they always get JSON errors.
        $exceptions->shouldRenderJsonWhen(fn (Request $request): bool => $request->is('internal/*', 'api/*') || $request->expectsJson());
        // Driver secrets (external node forms) never go to the session as old input on a validation failure.
        $exceptions->dontFlash(['credentials']);
    })->create();
