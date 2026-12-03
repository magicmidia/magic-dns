<?php

namespace Modules\Telemetry\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;
use Modules\Telemetry\Http\Controllers\MetricsController;
use Modules\Telemetry\Http\Controllers\PublicApiRouterController;

class RouteServiceProvider extends ServiceProvider
{
    protected string $name = 'Telemetry';

    public function map(): void
    {
        $this->mapApiRoutes();
        $this->mapWebRoutes();

        // Prometheus scrape (docs/11 §7): bearer token checked by the controller, no session/CSRF.
        Route::get('metrics', MetricsController::class)->middleware('throttle:60,1')->name('telemetry.metrics');

        // Query APIs (docs/16 C30): dynamic read-only router; auth, limits and CORS per API in the controller.
        Route::match(['GET', 'POST', 'OPTIONS'], 'public/v1/{path}', PublicApiRouterController::class)->where('path', '.*')->name('telemetry.public-api');
    }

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
