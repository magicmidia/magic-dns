<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Enums\Permission;
use Modules\Zones\Http\Controllers\Api\RecordController;
use Modules\Zones\Http\Controllers\Api\TsigKeyController;
use Modules\Zones\Http\Controllers\Api\ViewController;
use Modules\Zones\Http\Controllers\Api\ZoneController;
use Modules\Zones\Http\Controllers\RecordTemplateController;
use Modules\Zones\Http\Controllers\ReplicationController;
use Modules\Zones\Http\Controllers\ZoneDnssecController;
use Modules\Zones\Http\Controllers\ZonePublicationController;
use Modules\Zones\Http\Controllers\ZoneUpdateGrantController;
use Modules\Zones\Models\View;
use Modules\Zones\Models\Zone;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission;
// routes on a zone also need ZonePolicy (team scopes, docs/06 Onda 8), and GET /zones lists only visible zones.
Route::prefix('zones')->name('zones.')->group(function (): void {
    Route::get('/', [ZoneController::class, 'index'])->name('index')->middleware(ApiAbility::ZonesRead->middleware());
    Route::post('/', [ZoneController::class, 'store'])->name('store')->middleware(ApiAbility::ZonesWrite->middleware())->can('create', Zone::class);
    Route::post('import', [ZoneController::class, 'importNew'])->name('import-new')->middleware([...ApiAbility::ZonesWrite->middleware(), ...ApiAbility::RecordsWrite->middleware()])->can('create', Zone::class);
    Route::get('{zone}', [ZoneController::class, 'show'])->name('show')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::put('{zone}', [ZoneController::class, 'update'])->name('update')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');
    Route::get('{zone}/update-grants', [ZoneUpdateGrantController::class, 'apiIndex'])->name('update-grants.index')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::put('{zone}/update-grants', [ZoneUpdateGrantController::class, 'apiUpdate'])->name('update-grants.update')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');
    Route::delete('{zone}', [ZoneController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::ZonesWrite->middleware())->can('delete', 'zone');
    Route::get('{zone}/revisions', [ZoneController::class, 'revisions'])->name('revisions.index')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::get('{zone}/revisions/{serial}/diff', [ZoneController::class, 'diff'])->name('revisions.diff')->whereNumber('serial')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::get('{zone}/export', [ZoneController::class, 'export'])->name('export')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    // Rollback and import replace records: zones:write + records:write, and both permissions on the zone.
    Route::middleware([...ApiAbility::ZonesWrite->middleware(), ...ApiAbility::RecordsWrite->middleware(), 'can:update,zone', 'can:manageRecords,zone'])->group(function (): void {
        Route::post('{zone}/rollback', [ZoneController::class, 'rollback'])->name('rollback');
        Route::post('{zone}/import', [ZoneController::class, 'import'])->name('import');
    });
    Route::post('{zone}/dnssec', [ZoneController::class, 'dnssec'])->name('dnssec')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');
    Route::put('{zone}/transfer', [ZoneController::class, 'transfer'])->name('transfer')->middleware(ApiAbility::ZonesWrite->middleware())->can('update', 'zone');

    // DNSSEC policy and keys (docs/16 C35).
    Route::get('{zone}/dnssec', [ZoneDnssecController::class, 'apiShow'])->name('dnssec.show')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::middleware([...ApiAbility::ZonesWrite->middleware(), 'can:update,zone'])->group(function (): void {
        Route::put('{zone}/dnssec/policy', [ZoneDnssecController::class, 'apiPolicy'])->name('dnssec.policy');
        Route::post('{zone}/dnssec/rotate', [ZoneDnssecController::class, 'apiRotate'])->name('dnssec.rotate');
        Route::post('{zone}/dnssec/keys', [ZoneDnssecController::class, 'apiImportKey'])->name('dnssec.keys.import');
        Route::post('{zone}/dnssec/offline-signatures', [ZoneDnssecController::class, 'apiImportSignature'])->name('dnssec.offline-signatures.store');
        Route::post('{zone}/dnssec/submit-ds', [ZoneDnssecController::class, 'apiSubmitDs'])->name('dnssec.submit-ds');
    });

    // Two-step publication and approval (docs/16 C34).
    Route::get('{zone}/pending', [ZonePublicationController::class, 'apiState'])->name('pending')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
    Route::middleware([...ApiAbility::RecordsWrite->middleware(), 'can:manageRecords,zone'])->group(function (): void {
        Route::post('{zone}/publish', [ZonePublicationController::class, 'apiPublish'])->name('publish');
        Route::post('{zone}/discard', [ZonePublicationController::class, 'apiDiscard'])->name('discard');
    });
    Route::scopeBindings()->middleware([...ApiAbility::ZonesWrite->middleware(), 'can:update,zone'])->group(function (): void {
        Route::post('{zone}/change-requests/{changeRequest}/approve', [ZonePublicationController::class, 'apiApprove'])->name('change-requests.approve');
        Route::post('{zone}/change-requests/{changeRequest}/reject', [ZonePublicationController::class, 'apiReject'])->name('change-requests.reject');
    });

    Route::scopeBindings()->group(function (): void {
        Route::get('{zone}/records', [RecordController::class, 'index'])->name('records.index')->middleware(ApiAbility::ZonesRead->middleware())->can('view', 'zone');
        Route::middleware([...ApiAbility::RecordsWrite->middleware(), 'can:manageRecords,zone'])->group(function (): void {
            Route::post('{zone}/records', [RecordController::class, 'store'])->name('records.store');
            Route::put('{zone}/records/{record}', [RecordController::class, 'update'])->name('records.update');
            Route::delete('{zone}/records/{record}', [RecordController::class, 'destroy'])->name('records.destroy');
        });
    });
});

// Split-horizon views (docs/14 §1): writes need the GLOBAL zones.manage (ViewPolicy; views are not team-scoped).
Route::prefix('views')->name('views.')->group(function (): void {
    Route::get('/', [ViewController::class, 'index'])->name('index')->middleware(ApiAbility::ZonesRead->middleware());
    Route::get('{view}', [ViewController::class, 'show'])->name('show')->middleware(ApiAbility::ZonesRead->middleware());
    Route::middleware([...ApiAbility::ZonesWrite->middleware(), 'can:manage,'.View::class])->group(function (): void {
        Route::post('/', [ViewController::class, 'store'])->name('store');
        Route::put('{view}', [ViewController::class, 'update'])->name('update');
        Route::delete('{view}', [ViewController::class, 'destroy'])->name('destroy');
    });
});

Route::prefix('tsig-keys')->name('tsig-keys.')->group(function (): void {
    Route::get('/', [TsigKeyController::class, 'index'])->name('index')->middleware(ApiAbility::SecurityRead->middleware());
    Route::post('/', [TsigKeyController::class, 'store'])->name('store')->middleware(ApiAbility::SecurityWrite->middleware());
    Route::delete('{tsigKey}', [TsigKeyController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::SecurityWrite->middleware());
});

// Record templates (docs/16 C26): read with zones:read; writes need settings.manage.
Route::prefix('record-templates')->name('record-templates.')->group(function (): void {
    Route::get('/', [RecordTemplateController::class, 'apiIndex'])->name('index')->middleware(ApiAbility::ZonesRead->middleware());
    Route::get('{recordTemplate}', [RecordTemplateController::class, 'apiShow'])->name('show')->middleware(ApiAbility::ZonesRead->middleware());
    Route::middleware([...ApiAbility::ZonesWrite->middleware(), 'can:'.Permission::SettingsManage->value])->group(function (): void {
        Route::post('/', [RecordTemplateController::class, 'apiStore'])->name('store');
        Route::put('{recordTemplate}', [RecordTemplateController::class, 'apiUpdate'])->name('update');
        Route::delete('{recordTemplate}', [RecordTemplateController::class, 'apiDestroy'])->name('destroy');
    });
});

// Replications (docs/16 C31).
Route::get('replications', [ReplicationController::class, 'apiIndex'])->name('replications.index')->middleware(ApiAbility::ZonesRead->middleware());
