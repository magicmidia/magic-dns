<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Telemetry\Http\Controllers\Api\IncidentController;
use Modules\Telemetry\Http\Controllers\Api\QueryLogController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission.
Route::get('logs', QueryLogController::class)->middleware(ApiAbility::LogsRead->middleware())->name('logs.index');

Route::prefix('incidents')->name('incidents.')->group(function (): void {
    Route::middleware(ApiAbility::IncidentsRead->middleware())->group(function (): void {
        Route::get('/', [IncidentController::class, 'index'])->name('index');
        Route::get('{incident}', [IncidentController::class, 'show'])->name('show');
    });

    Route::middleware(ApiAbility::IncidentsWrite->middleware())->group(function (): void {
        Route::post('{incident}/ack', [IncidentController::class, 'acknowledge'])->name('ack');
        Route::post('{incident}/resolve', [IncidentController::class, 'resolve'])->name('resolve');
    });
});
