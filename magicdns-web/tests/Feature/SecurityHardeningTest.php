<?php

declare(strict_types=1);

use Illuminate\Routing\Route;
use Modules\Core\Enums\Role;

it('requires auth plus an authorization layer on every non-public route', function () {
    // Intended exceptions, with why each is safe. Exact route names or URIs:
    $exact = [
        'up',                       // health check
        'dashboard',                // Overview: the controller checks telemetry.view
        'profile',                  // own profile (password-confirmed)
        'filtering.',               // redirect /filtering → /filtering/blocklists (target is authorized)
        'telemetry.metrics',        // Prometheus: TELEMETRY_METRICS_TOKEN bearer
        'telemetry.public-api',     // query APIs /public/v1 (docs/16 C30): read-only, drafts 404, auth/limits per API in the controller
        'broadcasting/auth',        // per-channel authorization (routes/channels.php)
        'sanctum/csrf-cookie',
        'scramble.docs.ui',         // OpenAPI docs: any signed-in user (docs/14 §5)
        'scramble.docs.document',
        'palette.search',           // Command Palette: results filtered by permission/team scope (ZoneSearch, NodeSearch)
        'preferences.update',       // own preferences; a cluster outside the user's scope is a 403 (ClusterScope)
        'install.script',           // node bootstrap script: public, no secrets (the registration token authorizes the node)
        'install.ca',               // internal CA certificate (public by nature)
        'audit.verify',             // audit.view or settings.manage: canAny in AuditController::verify
    ];
    // Prefixes of route names or URIs:
    $prefixes = [
        'login', 'logout', 'password.', 'two-factor', 'user/', 'forgot-password', 'reset-password', // Fortify (public or own account)
        'internal/',                // gateway API: HMAC-signed (VerifyInternalSignature)
        'horizon',                  // Horizon's own gate
        'profile.',                 // own account: details, favorites (visibility via TeamAccess), sessions, tokens
        'webauthn.',                // own security keys (password-confirmed)
        'notifications.',           // own notifications only ($request->user()->notifications())
        'bug-reports.',             // own context only; nothing is sent externally (docs/16 C40)
        'api/v1/tokens',            // own API tokens: abilities:tokens:manage, bounded by the parent token
        'setup',                    // wizard: EnsureSetupOpen (404 once installed or any account exists)
        'sso/',                     // SAML login/ACS (guest, signed assertion) and public SP metadata
        'invitations/',             // signed 72 h link, guest only
        'node-config.',             // node settings: per-scope Gate in NodeConfigController (settings.manage / NodePolicy)
        'settings.resolution.cache.flush', // same per-scope Gate (write) in NodeConfigController::flushCache
        'storage/',
    ];

    $offenders = collect(app('router')->getRoutes()->getRoutes())
        ->reject(fn (Route $route): bool => in_array($route->getName(), $exact, true) || in_array($route->uri(), $exact, true)
            || array_any($prefixes, fn (string $p): bool => str_starts_with((string) $route->getName(), $p) || str_starts_with($route->uri(), $p)))
        ->filter(function (Route $route): bool {
            $middleware = array_filter($route->gatherMiddleware(), 'is_string');
            $auth = array_any($middleware, fn (string $m): bool => $m === 'auth' || str_starts_with($m, 'auth:'));
            $authorized = array_any($middleware, fn (string $m): bool => str_starts_with($m, 'can:'));

            return ! ($auth && $authorized);
        })
        ->map(fn (Route $route): string => implode('|', $route->methods()).' '.$route->uri())
        ->values()->all();

    expect($offenders)->toBe([]);
});

it('sends security headers with a nonce CSP on web pages', function () {
    $response = $this->actingAs(userWithRole(Role::Admin))->get('/users')->assertOk();

    $csp = (string) $response->headers->get('Content-Security-Policy');
    expect($csp)->toContain("frame-ancestors 'none'")->toMatch("/script-src 'self' 'nonce-[A-Za-z0-9]+'/")
        ->and($response->headers->get('X-Content-Type-Options'))->toBe('nosniff')
        ->and($response->headers->get('Referrer-Policy'))->toBe('strict-origin-when-cross-origin')
        ->and($response->headers->has('Strict-Transport-Security'))->toBeFalse(); // plain HTTP in tests
});

it('throttles secret-minting endpoints per user', function () {
    $this->actingAs($user = userWithRole(Role::Admin))->withSession(['auth.password_confirmed_at' => time()]);

    foreach (range(1, 10) as $i) {
        $this->post('/profile/tokens', ['name' => "t{$i}", 'abilities' => ['zones:read']])->assertRedirect();
    }
    $this->post('/profile/tokens', ['name' => 't11', 'abilities' => ['zones:read']])->assertTooManyRequests();

    expect($user->tokens()->count())->toBe(10);
});

it('hands the public Reverb endpoint to the browser at runtime (no secret)', function () {
    config(['broadcasting.default' => 'reverb', 'broadcasting.connections.reverb.key' => 'pub-key', 'broadcasting.connections.reverb.secret' => 'top-secret',
        'broadcasting.connections.reverb.options.host' => 'ws.dns.example', 'broadcasting.connections.reverb.options.port' => 443,
        'broadcasting.connections.reverb.options.scheme' => 'https']);

    $html = $this->get('/login')->assertOk()->getContent();
    preg_match('/<meta name="reverb-config" content="([^"]+)">/', (string) $html, $m);

    expect(json_decode(html_entity_decode($m[1] ?? ''), true))->toBe(['key' => 'pub-key', 'host' => 'ws.dns.example', 'port' => 443, 'scheme' => 'https'])
        ->and($html)->not->toContain('top-secret');
});
