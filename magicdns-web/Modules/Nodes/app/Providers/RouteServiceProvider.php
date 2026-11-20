<?php

namespace Modules\Nodes\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;
use Modules\Nodes\Http\Middleware\VerifyInternalSignature;

class RouteServiceProvider extends ServiceProvider
{
    protected string $name = 'Nodes';

    /**
     * Define the routes for the application.
     */
    public function map(): void
    {
        $this->mapInternalRoutes();
        $this->mapApiRoutes();
        $this->mapWebRoutes();
    }

    /**
     * Public API v1 (docs/08): Sanctum bearer token, 600 req/min per token (limiter in CoreServiceProvider).
     */
    protected function mapApiRoutes(): void
    {
        Route::middleware(['api', 'auth:sanctum', 'throttle:api-v1'])
            ->prefix('api/v1')
            ->name('api.v1.')
            ->group(module_path($this->name, '/routes/api.php'));
    }

    /**
     * Define the "web" routes for the application.
     *
     * These routes all receive session state, CSRF protection, etc.
     */
    protected function mapWebRoutes(): void
    {
        Route::middleware('web')->group(module_path($this->name, '/routes/web.php'));
    }

    /**
     * Gateway → Control Plane API (docs/07 §1): stateless, HMAC-signed, outside /api.
     */
    protected function mapInternalRoutes(): void
    {
        // Signature first: route-model binding must not leak which node ids exist to unsigned callers.
        Route::middleware([VerifyInternalSignature::class, 'api', 'throttle:internal'])
            ->prefix('internal/v1')
            ->name('internal.')
            ->group(module_path($this->name, '/routes/internal.php'));
    }
}
