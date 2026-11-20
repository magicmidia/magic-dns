<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Zones\Http\Controllers\Api\RecordController;
use Modules\Zones\Http\Controllers\Api\ZoneController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission.
Route::prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->middleware(ApiAbility::ZonesRead->middleware());
    Route::post('/', [ZoneController::class, 'store'])->name('store')->middleware(ApiAbility::ZonesWrite->middleware());
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->middleware(ApiAbility::ZonesRead->middleware());
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::ZonesWrite->middleware());
    Route::get('{zone}/revisions', [ZoneController::class, 'revisions'])->name('revisions.index')->middleware(ApiAbility::ZonesRead->middleware());

    Route::scopeBindings()->group(function (): void {
        Route::get('{zone}/records', [RecordController::class, 'index'])->name('records.index')->middleware(ApiAbility::ZonesRead->middleware());
        Route::post('{zone}/records', [RecordController::class, 'store'])->name('records.store')->middleware(ApiAbility::RecordsWrite->middleware());
        Route::put('{zone}/records/{record}', [RecordController::class, 'update'])->name('records.update')->middleware(ApiAbility::RecordsWrite->middleware());
        Route::delete('{zone}/records/{record}', [RecordController::class, 'destroy'])->name('records.destroy')->middleware(ApiAbility::RecordsWrite->middleware());
    });
});
