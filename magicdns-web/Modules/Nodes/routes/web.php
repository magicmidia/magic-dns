<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Http\Controllers\ClusterController;
use Modules\Nodes\Http\Controllers\DriverController;
use Modules\Nodes\Http\Controllers\InstallController;
use Modules\Nodes\Http\Controllers\NamedAclController;
use Modules\Nodes\Http\Controllers\NodeConfigController;
use Modules\Nodes\Http\Controllers\NodeController;
use Modules\Nodes\Http\Controllers\TlsCertificateController;
use Modules\Nodes\Models\Cluster;

// Topology: coarse `can:<permission>` (global role or some team; lists filtered). On a node: NodePolicy (its cluster
// in a team scope, docs/06 Onda 8). Registration tokens: NodePolicy::register. Clusters create/delete: global only.
Route::middleware('auth')->group(function (): void {
    Route::get('topology', [NodeController::class, 'index'])->name('nodes.topology')->can(Permission::NodesView->value);
    Route::get('drivers', [DriverController::class, 'index'])->name('drivers.index')->can(Permission::NodesView->value);

    // Node configuration (docs/16 C6): scope global|cluster:{id}|node:{id}, authorized per scope in the controller.
    Route::get('settings/node-config', [NodeConfigController::class, 'scopes'])->name('node-config.scopes');
    Route::get('settings/node-config/{section}', [NodeConfigController::class, 'show'])->name('node-config.show');
    Route::put('settings/node-config/{section}', [NodeConfigController::class, 'update'])->name('node-config.update');
    Route::delete('settings/node-config/{section}', [NodeConfigController::class, 'destroy'])->name('node-config.destroy');
    // Settings › Resolution and cache (M-CFG-RES): sections loaded by the page; cache flush on every node of a scope.
    Route::inertia('settings/resolution', 'Nodes::Settings/Resolution')->name('settings.resolution')->can(Permission::SettingsManage->value);
    Route::post('settings/resolution/cache/flush', [NodeConfigController::class, 'flushCache'])->name('settings.resolution.cache.flush');
    Route::get('nodes/{node}/config', [NodeConfigController::class, 'node'])->name('nodes.config')->can('view', 'node');
    Route::get('nodes/{node}', [NodeController::class, 'show'])->name('nodes.show')->can('view', 'node');
    Route::get('acls', [NamedAclController::class, 'index'])->name('acls.index')->can(Permission::NodesView->value);
    Route::middleware('can:'.Permission::SettingsManage->value)->group(function (): void {
        Route::post('acls', [NamedAclController::class, 'store'])->name('acls.store');
        Route::put('acls/{acl}', [NamedAclController::class, 'update'])->name('acls.update');
        Route::delete('acls/{acl}', [NamedAclController::class, 'destroy'])->name('acls.destroy');
    });

    Route::middleware('can:'.Permission::NodesManage->value)->group(function (): void {
        Route::post('nodes/tokens', [NodeController::class, 'storeToken'])->name('nodes.tokens.store')->middleware('throttle:sensitive');
        // External node (docs/13): NodePolicy::register on the chosen cluster, checked in the controller.
        Route::post('drivers/nodes', [DriverController::class, 'store'])->name('drivers.nodes.store')->middleware('throttle:sensitive');
        Route::post('clusters', [ClusterController::class, 'store'])->name('clusters.store')->can('create', Cluster::class);
        Route::put('clusters/{cluster}', [ClusterController::class, 'update'])->name('clusters.update')->can('update', 'cluster');
        Route::delete('clusters/{cluster}', [ClusterController::class, 'destroy'])->name('clusters.destroy')->can('delete', 'cluster');

        Route::middleware('can:manage,node')->group(function (): void {
            Route::put('nodes/{node}/profile', [NodeController::class, 'updateProfile'])->name('nodes.profile.update');
            Route::post('nodes/{node}/resync', [NodeController::class, 'resync'])->name('nodes.resync');
            Route::post('nodes/{node}/cache/flush', [NodeController::class, 'flushCache'])->name('nodes.cache.flush');
            Route::post('nodes/{node}/isolate', [NodeController::class, 'isolate'])->name('nodes.isolate');
            Route::post('nodes/{node}/reactivate', [NodeController::class, 'reactivate'])->name('nodes.reactivate');
            Route::post('nodes/{node}/maintenance', [NodeController::class, 'startMaintenance'])->name('nodes.maintenance.start');
            Route::delete('nodes/{node}/maintenance', [NodeController::class, 'endMaintenance'])->name('nodes.maintenance.end');
            Route::delete('nodes/{node}', [NodeController::class, 'destroy'])->name('nodes.destroy');
            Route::post('nodes/{node}/driver/test', [DriverController::class, 'test'])->name('nodes.driver.test');
            Route::put('drivers/nodes/{node}', [DriverController::class, 'update'])->name('drivers.nodes.update')->middleware('throttle:sensitive');
            Route::put('nodes/{node}/zones', [DriverController::class, 'updateZones'])->name('nodes.zones.update');
            Route::get('nodes/{node}/import', [DriverController::class, 'import'])->name('nodes.import');
            Route::post('nodes/{node}/import', [DriverController::class, 'storeImport'])->name('nodes.import.store');
        });
    });
});

// Node bootstrap (docs/16 C19): public on purpose (no secrets; the registration token authorizes the node).
Route::middleware('throttle:60,1')->group(function (): void {
    Route::get('install/node.sh', [InstallController::class, 'script'])->name('install.script');
    Route::get('install/ca.pem', [InstallController::class, 'ca'])->name('install.ca');
});

Route::middleware(['auth', 'can:'.Permission::SecurityManage->value])->prefix('security/certificates')->name('security.certificates.')->group(function (): void {
    Route::get('/', [TlsCertificateController::class, 'index'])->name('index');
    Route::middleware('throttle:sensitive')->group(function (): void {
        Route::post('acme', [TlsCertificateController::class, 'storeAcme'])->name('acme.store');
        Route::post('custom', [TlsCertificateController::class, 'storeCustom'])->name('custom.store');
        Route::post('{certificate}/renew', [TlsCertificateController::class, 'renew'])->name('renew');
        Route::post('acme-test', [TlsCertificateController::class, 'testAcme'])->name('acme.test');
    });
    // docs/16 C36: what each certificate serves (DoT/DoH/DoQ/XoT).
    Route::put('{certificate}/usage', [TlsCertificateController::class, 'usage'])->name('usage');
    Route::delete('{certificate}', [TlsCertificateController::class, 'destroy'])->name('destroy');
});
