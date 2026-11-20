<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Nodes\Http\Controllers\Api\NodeController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission;
// routes on a node also need NodePolicy (team scopes, docs/06 Onda 8); lists only show visible nodes/zones.
Route::middleware(ApiAbility::NodesRead->middleware())->group(function (): void {
    Route::get('nodes', [NodeController::class, 'index'])->name('nodes.index');
    Route::get('nodes/{node}', [NodeController::class, 'show'])->name('nodes.show')->can('view', 'node');
    Route::get('sync/status', [NodeController::class, 'syncStatus'])->name('sync.status');
});

Route::middleware([...ApiAbility::NodesWrite->middleware(), 'can:manage,node'])->group(function (): void {
    Route::post('nodes/{node}/resync', [NodeController::class, 'resync'])->name('nodes.resync');
    Route::post('nodes/{node}/cache/flush', [NodeController::class, 'flushCache'])->name('nodes.cache.flush');
    Route::post('nodes/{node}/isolate', [NodeController::class, 'isolate'])->name('nodes.isolate');
    Route::post('nodes/{node}/reactivate', [NodeController::class, 'reactivate'])->name('nodes.reactivate');
});
