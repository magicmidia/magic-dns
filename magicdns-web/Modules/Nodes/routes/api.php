<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Enums\Permission;
use Modules\Nodes\Http\Controllers\Api\ClusterController;
use Modules\Nodes\Http\Controllers\Api\ExternalNodeController;
use Modules\Nodes\Http\Controllers\Api\NodeController;
use Modules\Nodes\Http\Controllers\NamedAclController;
use Modules\Nodes\Http\Controllers\NodeConfigController;
use Modules\Nodes\Models\Cluster;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission;
// routes on a node also need NodePolicy (team scopes, docs/06 Onda 8); lists only show visible nodes/zones.
Route::middleware(ApiAbility::NodesRead->middleware())->group(function (): void {
    Route::get('nodes', [NodeController::class, 'index'])->name('nodes.index');
    Route::get('nodes/{node}', [NodeController::class, 'show'])->name('nodes.show')->can('view', 'node');
    Route::get('sync/status', [NodeController::class, 'syncStatus'])->name('sync.status');
    Route::get('health/nodes', [NodeController::class, 'health'])->name('health.nodes');
    Route::get('nodes/{node}/config', [NodeConfigController::class, 'node'])->name('nodes.config')->can('view', 'node');
    Route::get('settings/node-config/{section}', [NodeConfigController::class, 'show'])->name('node-config.show');
    Route::get('acls', [NamedAclController::class, 'index'])->name('acls.index');
});

// Node configuration and named ACLs (docs/16 C6): scope authorized in the controller; ACL writes need settings.manage.
Route::middleware(ApiAbility::NodesWrite->middleware())->group(function (): void {
    Route::put('settings/node-config/{section}', [NodeConfigController::class, 'update'])->name('node-config.update');
    Route::delete('settings/node-config/{section}', [NodeConfigController::class, 'destroy'])->name('node-config.destroy');
    Route::middleware('can:'.Permission::SettingsManage->value)->group(function (): void {
        Route::post('acls', [NamedAclController::class, 'store'])->name('acls.store');
        Route::put('acls/{acl}', [NamedAclController::class, 'update'])->name('acls.update');
        Route::delete('acls/{acl}', [NamedAclController::class, 'destroy'])->name('acls.destroy');
    });
    // Edit an external node (docs/16 C13): connection tested before saving unless `force`.
    Route::put('nodes/{node}', [ExternalNodeController::class, 'update'])->name('nodes.update')->middleware('can:manage,node');
});

// Clusters (docs/16 C2): create/edit/delete need the global nodes.manage (ClusterPolicy).
Route::prefix('clusters')->name('clusters.')->group(function (): void {
    Route::get('/', [ClusterController::class, 'index'])->name('index')->middleware(ApiAbility::NodesRead->middleware());
    Route::get('{cluster}', [ClusterController::class, 'show'])->name('show')->middleware(ApiAbility::NodesRead->middleware())->can('view', 'cluster');
    Route::post('/', [ClusterController::class, 'store'])->name('store')->middleware(ApiAbility::NodesWrite->middleware())->can('create', Cluster::class);
    Route::put('{cluster}', [ClusterController::class, 'update'])->name('update')->middleware(ApiAbility::NodesWrite->middleware())->can('update', 'cluster');
    Route::delete('{cluster}', [ClusterController::class, 'destroy'])->name('destroy')->middleware(ApiAbility::NodesWrite->middleware())->can('delete', 'cluster');
});

// External nodes (docs/13 §4). Creating one: NodePolicy::register on the cluster (in the controller).
Route::middleware(ApiAbility::NodesWrite->middleware())->post('nodes', [ExternalNodeController::class, 'store'])->name('nodes.store');
Route::middleware([...ApiAbility::NodesRead->middleware(), 'can:view,node'])->get('nodes/{node}/zones', [ExternalNodeController::class, 'zones'])->name('nodes.zones.index');

Route::middleware([...ApiAbility::NodesWrite->middleware(), 'can:manage,node'])->group(function (): void {
    Route::post('nodes/{node}/test', [ExternalNodeController::class, 'test'])->name('nodes.test');
    Route::put('nodes/{node}/zones', [ExternalNodeController::class, 'updateZones'])->name('nodes.zones.update');
    // Importing creates zones: zones:write too (+ global zones.manage, checked in the controller).
    Route::post('nodes/{node}/import', [ExternalNodeController::class, 'import'])->name('nodes.import')->middleware('abilities:'.ApiAbility::ZonesWrite->value);

    Route::put('nodes/{node}/profile', [NodeController::class, 'updateProfile'])->name('nodes.profile.update');
    Route::post('nodes/{node}/resync', [NodeController::class, 'resync'])->name('nodes.resync');
    Route::post('nodes/{node}/cache/flush', [NodeController::class, 'flushCache'])->name('nodes.cache.flush');
    Route::post('nodes/{node}/isolate', [NodeController::class, 'isolate'])->name('nodes.isolate');
    Route::post('nodes/{node}/reactivate', [NodeController::class, 'reactivate'])->name('nodes.reactivate');
});
