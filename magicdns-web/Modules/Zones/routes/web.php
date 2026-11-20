<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Zones\Http\Controllers\RecordController;
use Modules\Zones\Http\Controllers\TsigKeyController;
use Modules\Zones\Http\Controllers\ZoneController;
use Modules\Zones\Http\Controllers\ZoneSecurityController;
use Modules\Zones\Models\Zone;

// Index: coarse `can:<permission>` (global role or some team; the list is then filtered). Everything on a zone:
// ZonePolicy (global role or a team scope covering it, docs/06 Onda 8).
Route::middleware('auth')->prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->can(Permission::ZonesView->value);
    Route::post('/', [ZoneController::class, 'store'])->name('store')->can('create', Zone::class);
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->can('view', 'zone');
    Route::put('{zone}/soa', [ZoneController::class, 'updateSoa'])->name('soa.update')->can('update', 'zone');
    Route::put('{zone}/destinations', [ZoneController::class, 'updateDestinations'])->name('destinations.update')->can('update', 'zone');
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->can('delete', 'zone');

    Route::middleware('can:update,zone')->group(function (): void {
        Route::post('{zone}/dnssec', [ZoneSecurityController::class, 'dnssec'])->name('dnssec.update');
        Route::post('{zone}/dnssec/ksk-rollover', [ZoneSecurityController::class, 'startKskRollover'])->name('dnssec.ksk.start');
        Route::post('{zone}/dnssec/ksk-rollover/confirm', [ZoneSecurityController::class, 'confirmKskRollover'])->name('dnssec.ksk.confirm');
        Route::put('{zone}/transfer', [ZoneSecurityController::class, 'transfer'])->name('transfer.update');
    });

    Route::scopeBindings()->middleware('can:manageRecords,zone')->group(function (): void {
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
