<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Zones\Http\Controllers\RecordController;
use Modules\Zones\Http\Controllers\TsigKeyController;
use Modules\Zones\Http\Controllers\ZoneController;
use Modules\Zones\Http\Controllers\ZoneSecurityController;

Route::middleware('auth')->prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->can(Permission::ZonesView->value);
    Route::post('/', [ZoneController::class, 'store'])->name('store')->can(Permission::ZonesManage->value);
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->can(Permission::ZonesView->value);
    Route::put('{zone}/soa', [ZoneController::class, 'updateSoa'])->name('soa.update')->can(Permission::ZonesManage->value);
    Route::put('{zone}/destinations', [ZoneController::class, 'updateDestinations'])->name('destinations.update')->can(Permission::ZonesManage->value);
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->can(Permission::ZonesManage->value);

    Route::middleware('can:'.Permission::ZonesManage->value)->group(function (): void {
        Route::post('{zone}/dnssec', [ZoneSecurityController::class, 'dnssec'])->name('dnssec.update');
        Route::post('{zone}/dnssec/ksk-rollover', [ZoneSecurityController::class, 'startKskRollover'])->name('dnssec.ksk.start');
        Route::post('{zone}/dnssec/ksk-rollover/confirm', [ZoneSecurityController::class, 'confirmKskRollover'])->name('dnssec.ksk.confirm');
        Route::put('{zone}/transfer', [ZoneSecurityController::class, 'transfer'])->name('transfer.update');
    });

    Route::scopeBindings()->middleware('can:'.Permission::RecordsManage->value)->group(function (): void {
        Route::post('{zone}/records', [RecordController::class, 'store'])->name('records.store');
        Route::put('{zone}/records/{record}', [RecordController::class, 'update'])->name('records.update');
        Route::delete('{zone}/records/{record}', [RecordController::class, 'destroy'])->name('records.destroy');
    });
});

Route::middleware(['auth', 'can:'.Permission::SecurityManage->value])->prefix('security/tsig-keys')->name('security.tsig-keys.')->group(function (): void {
    Route::get('/', [TsigKeyController::class, 'index'])->name('index');
    Route::post('/', [TsigKeyController::class, 'store'])->name('store');
    Route::delete('{tsigKey}', [TsigKeyController::class, 'destroy'])->name('destroy');
});
