<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Http\Controllers\ClusterController;
use Modules\Nodes\Http\Controllers\DriverController;
use Modules\Nodes\Http\Controllers\NodeController;
use Modules\Nodes\Http\Controllers\TlsCertificateController;
use Modules\Nodes\Models\Cluster;

// Topology: coarse `can:<permission>` (global role or some team; lists filtered). On a node: NodePolicy (its cluster
// in a team scope, docs/06 Onda 8). Registration tokens: NodePolicy::register. Clusters create/delete: global only.
Route::middleware('auth')->group(function (): void {
    Route::get('topology', [NodeController::class, 'index'])->name('nodes.topology')->can(Permission::NodesView->value);
    Route::get('drivers', [DriverController::class, 'index'])->name('drivers.index')->can(Permission::NodesView->value);

    Route::middleware('can:'.Permission::NodesManage->value)->group(function (): void {
        Route::post('nodes/tokens', [NodeController::class, 'storeToken'])->name('nodes.tokens.store')->middleware('throttle:sensitive');
        // External node (docs/13): NodePolicy::register on the chosen cluster, checked in the controller.
        Route::post('drivers/nodes', [DriverController::class, 'store'])->name('drivers.nodes.store')->middleware('throttle:sensitive');
        Route::post('clusters', [ClusterController::class, 'store'])->name('clusters.store')->can('create', Cluster::class);
        Route::delete('clusters/{cluster}', [ClusterController::class, 'destroy'])->name('clusters.destroy')->can('delete', 'cluster');

        Route::middleware('can:manage,node')->group(function (): void {
            Route::post('nodes/{node}/resync', [NodeController::class, 'resync'])->name('nodes.resync');
            Route::post('nodes/{node}/cache/flush', [NodeController::class, 'flushCache'])->name('nodes.cache.flush');
            Route::post('nodes/{node}/isolate', [NodeController::class, 'isolate'])->name('nodes.isolate');
            Route::post('nodes/{node}/reactivate', [NodeController::class, 'reactivate'])->name('nodes.reactivate');
            Route::post('nodes/{node}/maintenance', [NodeController::class, 'startMaintenance'])->name('nodes.maintenance.start');
            Route::delete('nodes/{node}/maintenance', [NodeController::class, 'endMaintenance'])->name('nodes.maintenance.end');
            Route::delete('nodes/{node}', [NodeController::class, 'destroy'])->name('nodes.destroy');
            Route::post('nodes/{node}/driver/test', [DriverController::class, 'test'])->name('nodes.driver.test');
            Route::put('nodes/{node}/zones', [DriverController::class, 'updateZones'])->name('nodes.zones.update');
            Route::get('nodes/{node}/import', [DriverController::class, 'import'])->name('nodes.import');
            Route::post('nodes/{node}/import', [DriverController::class, 'storeImport'])->name('nodes.import.store');
        });
    });
});

Route::middleware(['auth', 'can:'.Permission::SecurityManage->value])->prefix('security/certificates')->name('security.certificates.')->group(function (): void {
    Route::get('/', [TlsCertificateController::class, 'index'])->name('index');
    Route::middleware('throttle:sensitive')->group(function (): void {
        Route::post('acme', [TlsCertificateController::class, 'storeAcme'])->name('acme.store');
        Route::post('custom', [TlsCertificateController::class, 'storeCustom'])->name('custom.store');
        Route::post('{certificate}/renew', [TlsCertificateController::class, 'renew'])->name('renew');
    });
    Route::delete('{certificate}', [TlsCertificateController::class, 'destroy'])->name('destroy');
});
