<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Http\Controllers\Api\IncidentController;
use Modules\Telemetry\Http\Controllers\Api\OverviewController;
use Modules\Telemetry\Http\Controllers\Api\QueryLogController;
use Modules\Telemetry\Http\Controllers\SystemLogController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission.
Route::get('logs', QueryLogController::class)->middleware(ApiAbility::LogsRead->middleware())->name('logs.index');
// System logs (docs/16 C24): logs:read token ability + logs.system.view permission; same JSON as the Web rows.
Route::get('system-logs', [SystemLogController::class, 'rows'])->middleware(['abilities:'.ApiAbility::LogsRead->value, 'can:'.Permission::LogsSystemView->value])->name('system-logs.index');
// KPIs + open alerts (docs/16 C16): incidents:read (telemetry.view through the ability's permission).
Route::get('overview', OverviewController::class)->middleware(ApiAbility::IncidentsRead->middleware())->name('overview');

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
