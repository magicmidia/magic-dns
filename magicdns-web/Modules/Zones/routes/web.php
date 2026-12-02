<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Zones\Http\Controllers\RecordController;
use Modules\Zones\Http\Controllers\TsigKeyController;
use Modules\Zones\Http\Controllers\ViewController;
use Modules\Zones\Http\Controllers\ZoneController;
use Modules\Zones\Http\Controllers\ZoneHistoryController;
use Modules\Zones\Http\Controllers\ZoneSecurityController;
use Modules\Zones\Http\Controllers\ZoneUpdateGrantController;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

// Index: coarse `can:<permission>` (global role or some team; the list is then filtered). Everything on a zone:
// ZonePolicy (global role or a team scope covering it, docs/06 Onda 8).
Route::middleware('auth')->prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->can(Permission::ZonesView->value);
    Route::post('/', [ZoneController::class, 'store'])->name('store')->can('create', Zone::class);
    Route::post('import', [ZoneHistoryController::class, 'importNew'])->name('import-new')->can('create', Zone::class);
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->can('view', 'zone');
    Route::get('{zone}/revisions/{serial}/diff', [ZoneHistoryController::class, 'diff'])->name('revisions.diff')->whereNumber('serial')->can('view', 'zone');
    Route::get('{zone}/export', [ZoneHistoryController::class, 'export'])->name('export')->can('view', 'zone');
    Route::put('{zone}', [ZoneController::class, 'update'])->name('update')->can('update', 'zone');
    Route::put('{zone}/update-grants', [ZoneUpdateGrantController::class, 'update'])->name('update-grants.update')->can('update', 'zone');
    Route::put('{zone}/soa', [ZoneController::class, 'updateSoa'])->name('soa.update')->can('update', 'zone');
    Route::put('{zone}/destinations', [ZoneController::class, 'updateDestinations'])->name('destinations.update')->can('update', 'zone');
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->can('delete', 'zone');

    // Rollback and import replace records too: they also need records.manage on the zone.
    Route::middleware(['can:update,zone', 'can:manageRecords,zone'])->group(function (): void {
        Route::post('{zone}/rollback', [ZoneHistoryController::class, 'rollback'])->name('rollback');
        Route::post('{zone}/import', [ZoneHistoryController::class, 'import'])->name('import');
    });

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

// Split-horizon views (docs/14 §1).
Route::middleware('auth')->prefix('views')->name('views.')->group(function (): void {
    Route::get('/', [ViewController::class, 'index'])->name('index')->can(Permission::ZonesView->value);
    // Global zones.manage only (ViewPolicy): a team scope never covers views.
    Route::middleware('can:manage,'.View::class)->group(function (): void {
        Route::post('/', [ViewController::class, 'store'])->name('store');
        Route::put('{view}', [ViewController::class, 'update'])->name('update');
        Route::delete('{view}', [ViewController::class, 'destroy'])->name('destroy');
    });
});

Route::middleware(['auth', 'can:'.Permission::SecurityManage->value])->prefix('security/tsig-keys')->name('security.tsig-keys.')->group(function (): void {
    Route::get('/', [TsigKeyController::class, 'index'])->name('index');
    Route::post('/', [TsigKeyController::class, 'store'])->name('store');
    Route::delete('{tsigKey}', [TsigKeyController::class, 'destroy'])->name('destroy');
});
