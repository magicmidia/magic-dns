<?php

use App\Http\Middleware\ApplySecuritySettings;
use App\Http\Middleware\BlockWritesInMaintenance;
use App\Http\Middleware\EnforcePanelAccess;
use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\LogSensitiveRead;
use App\Http\Middleware\RedirectToSetup;
use App\Http\Middleware\SecurityHeaders;
use App\Models\User;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Request;
use Laravel\Sanctum\Http\Middleware\CheckAbilities;
use Modules\Core\Support\Notifier;
use Symfony\Component\HttpFoundation\Response;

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
        $middleware->web(prepend: [ApplySecuritySettings::class], append: [
            SecurityHeaders::class,
            RedirectToSetup::class,
            EnforcePanelAccess::class,
            BlockWritesInMaintenance::class,
            HandleInertiaRequests::class,
        ]);
        $middleware->api(append: [BlockWritesInMaintenance::class]);
        $middleware->alias(['abilities' => CheckAbilities::class, 'audit.read' => LogSensitiveRead::class]);
        // The SAML IdP posts the assertion cross-site (docs/16 C21); it is verified by its XML signature.
        $middleware->validateCsrfTokens(except: ['sso/acs']);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // magic-dns-gateway and API clients (CLI, Terraform, CI) may omit Accept: application/json; they always get JSON errors.
        $exceptions->shouldRenderJsonWhen(fn (Request $request): bool => $request->is('internal/*', 'api/*') || $request->expectsJson());
        // Driver secrets (external node forms) never go to the session as old input on a validation failure.
        $exceptions->dontFlash(['credentials']);
        // "Permissão negada" in the user's notification center (docs/16 C39); repeats muted per path.
        $exceptions->respond(function (Response $response, Throwable $e, Request $request): Response {
            $user = $request->user();
            if ($response->getStatusCode() === 403 && $user !== null && ! $request->is('internal/*')) {
                rescue(fn () => Notifier::send('permission_denied', __('Permission denied'), __('Access to :path was denied.', ['path' => '/'.$request->path()]),
                    subject: $user->getAuthIdentifier().':'.$request->path(), audience: null, users: $user instanceof User ? [$user] : [], severity: 'warn'), report: false);
            }

            return $response;
        });
    })->create();
