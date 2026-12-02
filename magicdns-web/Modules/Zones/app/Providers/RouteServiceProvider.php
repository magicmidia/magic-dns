<?php

namespace Modules\Zones\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;
use Modules\Nodes\Http\Middleware\VerifyInternalSignature;

class RouteServiceProvider extends ServiceProvider
{
    protected string $name = 'Zones';

    /**
     * Called before routes are registered.
     *
     * Register any model bindings or pattern based filters.
     */
    public function boot(): void
    {
        parent::boot();
    }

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
     * Gateway → Control Plane (docs/07 §1, docs/16 C3): same HMAC signature and limiter as the Nodes internal routes.
     */
    protected function mapInternalRoutes(): void
    {
        Route::middleware([VerifyInternalSignature::class, 'api', 'throttle:internal'])
            ->prefix('internal/v1')
            ->name('internal.')
            ->group(module_path($this->name, '/routes/internal.php'));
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
     * Public API v1 (docs/08): Sanctum bearer token, 600 req/min per token (limiter in CoreServiceProvider).
     */
    protected function mapApiRoutes(): void
    {
        Route::middleware(['api', 'auth:sanctum', 'throttle:api-v1'])
            ->prefix('api/v1')
            ->name('api.v1.')
            ->group(module_path($this->name, '/routes/api.php'));
    }
}
