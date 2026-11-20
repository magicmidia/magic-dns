<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Zones\Http\Controllers\Api\RecordController;
use Modules\Zones\Http\Controllers\Api\TsigKeyController;
use Modules\Zones\Http\Controllers\Api\ZoneController;
use Modules\Zones\Models\Zone;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission;
// routes on a zone also need ZonePolicy (team scopes, docs/06 Onda 8), and GET /zones lists only visible zones.
Route::prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->middleware(ApiAbility::ZonesRead->middleware());
    Route::post('/', [ZoneController::class, 'store'])->name('store')->middleware(ApiAbility::ZonesWrite->middleware())->can('create', Zone::class);
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::ZonesWrite->middleware())->can('delete', 'zone');
    Route::get('{zone}/revisions', [ZoneController::class, 'revisions'])->name('revisions.index')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::post('{zone}/dnssec', [ZoneController::class, 'dnssec'])->name('dnssec')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');
    Route::put('{zone}/transfer', [ZoneController::class, 'transfer'])->name('transfer')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');

    Route::scopeBindings()->group(function (): void {
        Route::get('{zone}/records', [RecordController::class, 'index'])->name('records.index')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
        Route::middleware([...ApiAbility::RecordsWrite->middleware(), 'can:manageRecords,zone'])->group(function (): void {
            Route::post('{zone}/records', [RecordController::class, 'store'])->name('records.store');
            Route::put('{zone}/records/{record}', [RecordController::class, 'update'])->name('records.update');
            Route::delete('{zone}/records/{record}', [RecordController::class, 'destroy'])->name('records.destroy');
        });
    });
});

Route::prefix('tsig-keys')->name('tsig-keys.')->group(function (): void {
    Route::get('/', [TsigKeyController::class, 'index'])->name('index')->middleware(ApiAbility::SecurityRead->middleware());
    Route::post('/', [TsigKeyController::class, 'store'])->name('store')->middleware(ApiAbility::SecurityWrite->middleware());
    Route::delete('{tsigKey}', [TsigKeyController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::SecurityWrite->middleware());
});
