<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Zones\Http\Controllers\EppRegistryController;
use Modules\Zones\Http\Controllers\RecordController;
use Modules\Zones\Http\Controllers\RecordTemplateController;
use Modules\Zones\Http\Controllers\ReplicationController;
use Modules\Zones\Http\Controllers\TsigKeyController;
use Modules\Zones\Http\Controllers\ViewController;
use Modules\Zones\Http\Controllers\ZoneController;
use Modules\Zones\Http\Controllers\ZoneDnssecController;
use Modules\Zones\Http\Controllers\ZoneHistoryController;
use Modules\Zones\Http\Controllers\ZonePublicationController;
use Modules\Zones\Http\Controllers\ZoneSecurityController;
use Modules\Zones\Http\Controllers\ZoneSettingsController;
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
        // DNSSEC policy and keys (docs/16 C35).
        Route::put('{zone}/dnssec/policy', [ZoneDnssecController::class, 'policy'])->name('dnssec.policy');
        Route::post('{zone}/dnssec/rotate', [ZoneDnssecController::class, 'rotate'])->name('dnssec.rotate');
        Route::post('{zone}/dnssec/keys', [ZoneDnssecController::class, 'importKey'])->name('dnssec.keys.import');
        Route::post('{zone}/dnssec/offline-signatures', [ZoneDnssecController::class, 'importSignature'])->name('dnssec.offline-signatures.store');
        Route::post('{zone}/dnssec/submit-ds', [ZoneDnssecController::class, 'submitDs'])->name('dnssec.submit-ds');
    });

    // Two-step publication and approval (docs/16 C34): publishing drafts needs records.manage; deciding a change
    // request on a critical zone needs zone update rights (the author never approves their own request).
    Route::middleware('can:manageRecords,zone')->group(function (): void {
        Route::post('{zone}/publish', [ZonePublicationController::class, 'publish'])->name('publish');
        Route::post('{zone}/discard', [ZonePublicationController::class, 'discard'])->name('discard');
    });
    Route::scopeBindings()->middleware('can:update,zone')->group(function (): void {
        Route::post('{zone}/change-requests/{changeRequest}/approve', [ZonePublicationController::class, 'approve'])->name('change-requests.approve');
        Route::post('{zone}/change-requests/{changeRequest}/reject', [ZonePublicationController::class, 'reject'])->name('change-requests.reject');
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
    Route::post('{tsigKey}/rotate', [ZoneSettingsController::class, 'rotateTsig'])->name('rotate');
});

// Replications (docs/16 C31): list of zone_transfers; "sync now" resyncs only nodes the user may manage.
Route::middleware(['auth', 'can:'.Permission::ZonesView->value])->prefix('replications')->name('replications.')->group(function (): void {
    Route::get('/', [ReplicationController::class, 'index'])->name('index');
    Route::post('sync', [ReplicationController::class, 'sync'])->name('sync')->can(Permission::NodesManage->value);
});

// Settings screens of the mock backed by Zones (docs/16 §6.3): settings.manage, security.manage for M-CFG-SEG. Core's
// `settings/{group}` only takes its own groups, so single-word paths are free.
Route::middleware(['auth', 'can:'.Permission::SettingsManage->value])->prefix('settings')->name('settings.')->group(function (): void {
    Route::get('zones', [ZoneSettingsController::class, 'zones'])->name('zones.edit');
    Route::put('zones', [ZoneSettingsController::class, 'updateZones'])->name('zones.update');
    Route::get('dnssec', [ZoneSettingsController::class, 'dnssec'])->name('dnssec.edit');
    Route::put('dnssec', [ZoneSettingsController::class, 'updateDnssec'])->name('dnssec.update');
    Route::get('transfers', [ZoneSettingsController::class, 'transfers'])->name('transfers.edit');
    Route::put('transfers', [ZoneSettingsController::class, 'updateTransfers'])->name('transfers.update');
    Route::post('transfers/catalog/publish', [ZoneSettingsController::class, 'publishCatalog'])->name('transfers.catalog.publish');

    Route::post('record-templates', [RecordTemplateController::class, 'store'])->name('record-templates.store');
    Route::put('record-templates/{recordTemplate}', [RecordTemplateController::class, 'update'])->name('record-templates.update');
    Route::delete('record-templates/{recordTemplate}', [RecordTemplateController::class, 'destroy'])->name('record-templates.destroy');

    Route::post('epp-registries', [EppRegistryController::class, 'store'])->name('epp-registries.store');
    Route::put('epp-registries/{eppRegistry}', [EppRegistryController::class, 'update'])->name('epp-registries.update');
    Route::delete('epp-registries/{eppRegistry}', [EppRegistryController::class, 'destroy'])->name('epp-registries.destroy');
});

Route::middleware(['auth', 'can:'.Permission::SecurityManage->value])->prefix('settings')->name('settings.')->group(function (): void {
    Route::get('dns-security', [ZoneSettingsController::class, 'security'])->name('dns-security.edit');
    Route::put('dynamic-update', [ZoneSettingsController::class, 'updateDynamicUpdate'])->name('dynamic-update.update');
    Route::put('tsig-rotation', [ZoneSettingsController::class, 'updateTsigRotation'])->name('tsig-rotation.update');
});
