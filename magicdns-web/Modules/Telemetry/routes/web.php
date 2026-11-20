<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Http\Controllers\AlertingController;
use Modules\Telemetry\Http\Controllers\IncidentController;
use Modules\Telemetry\Http\Controllers\OverviewController;
use Modules\Telemetry\Http\Controllers\QueryLogController;

Route::middleware('auth')->group(function (): void {
    // Home: everyone signed in; the KPIs need telemetry.view (checked by the controller).
    Route::get('/', OverviewController::class)->name('dashboard');

    Route::middleware('can:'.Permission::TelemetryView->value)->group(function (): void {
        Route::get('logs', [QueryLogController::class, 'index'])->name('telemetry.logs');
        Route::get('logs/rows', [QueryLogController::class, 'rows'])->name('telemetry.logs.rows');
        Route::get('incidents', [IncidentController::class, 'index'])->name('telemetry.incidents');
        Route::get('incidents/latest', [IncidentController::class, 'latest'])->name('telemetry.incidents.latest');
    });

    Route::middleware('can:'.Permission::IncidentsManage->value)->prefix('incidents/{incident}')->name('telemetry.incidents.')->group(function (): void {
        Route::post('ack', [IncidentController::class, 'acknowledge'])->name('ack');
        Route::post('resolve', [IncidentController::class, 'resolve'])->name('resolve');
        Route::post('comments', [IncidentController::class, 'comment'])->name('comment');
        Route::post('node/{action}', [IncidentController::class, 'nodeAction'])->whereIn('action', ['isolate', 'resync'])->name('node');
    });

    Route::middleware('can:'.Permission::NotificationsManage->value)->name('telemetry.')->group(function (): void {
        Route::get('alerting', [AlertingController::class, 'index'])->name('alerting');
        Route::post('alerting/channels', [AlertingController::class, 'store'])->name('channels.store');
        Route::put('alerting/channels/{channel}', [AlertingController::class, 'update'])->name('channels.update');
        Route::delete('alerting/channels/{channel}', [AlertingController::class, 'destroy'])->name('channels.destroy');
        Route::post('alerting/channels/{channel}/test', [AlertingController::class, 'test'])->name('channels.test');
        Route::put('alerting/rules/{rule}', [AlertingController::class, 'updateRule'])->name('rules.update');
        Route::put('alerting/retention', [AlertingController::class, 'updateRetention'])->name('retention.update');
    });
});
