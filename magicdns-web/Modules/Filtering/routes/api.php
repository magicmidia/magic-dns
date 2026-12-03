<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Filtering\Http\Controllers\Api\BlocklistController;
use Modules\Filtering\Http\Controllers\Api\PolicyController;
use Modules\Filtering\Http\Controllers\Api\RuleController;
use Modules\Filtering\Http\Controllers\Api\SimulatorController;
use Modules\Filtering\Http\Controllers\FilteringSettingsController;
use Modules\Filtering\Http\Controllers\RewriteController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Each route needs token ability AND RBAC permission.
Route::prefix('filtering')->name('filtering.')->group(function (): void {
    Route::middleware(ApiAbility::FilteringRead->middleware())->group(function (): void {
        Route::get('blocklists', [BlocklistController::class, 'index'])->name('blocklists.index');
        Route::get('blocklists/{blocklist}', [BlocklistController::class, 'show'])->name('blocklists.show');
        Route::get('policies', [PolicyController::class, 'index'])->name('policies.index');
        Route::get('policies/{policy}', [PolicyController::class, 'show'])->name('policies.show');
        Route::get('rules', [RuleController::class, 'index'])->name('rules.index');
        Route::post('test', SimulatorController::class)->name('test');
        Route::get('settings', [FilteringSettingsController::class, 'show'])->name('settings.show');
        Route::get('status', [FilteringSettingsController::class, 'status'])->name('status');
        Route::get('rewrites', [RewriteController::class, 'apiIndex'])->name('rewrites.index');
    });

    Route::middleware(ApiAbility::FilteringWrite->middleware())->group(function (): void {
        Route::post('blocklists', [BlocklistController::class, 'store'])->name('blocklists.store');
        Route::post('blocklists/refresh', [BlocklistController::class, 'refreshAll'])->name('blocklists.refresh-all');
        Route::put('blocklists/{blocklist}', [BlocklistController::class, 'update'])->name('blocklists.update');
        Route::delete('blocklists/{blocklist}', [BlocklistController::class, 'destroy'])->name('blocklists.destroy');
        Route::post('blocklists/{blocklist}/refresh', [BlocklistController::class, 'refresh'])->name('blocklists.refresh');

        Route::post('policies', [PolicyController::class, 'store'])->name('policies.store');
        Route::put('policies/order', [PolicyController::class, 'reorder'])->name('policies.reorder');
        Route::put('policies/{policy}', [PolicyController::class, 'update'])->name('policies.update');
        Route::delete('policies/{policy}', [PolicyController::class, 'destroy'])->name('policies.destroy');

        Route::post('rules', [RuleController::class, 'store'])->name('rules.store');
        Route::put('rules/{rule}', [RuleController::class, 'update'])->name('rules.update');
        Route::delete('rules/{rule}', [RuleController::class, 'destroy'])->name('rules.destroy');

        Route::put('settings', [FilteringSettingsController::class, 'update'])->name('settings.update');

        Route::post('rewrites', [RewriteController::class, 'apiStore'])->name('rewrites.store');
        Route::put('rewrites/{rewrite}', [RewriteController::class, 'apiUpdate'])->name('rewrites.update');
        Route::delete('rewrites/{rewrite}', [RewriteController::class, 'apiDestroy'])->name('rewrites.destroy');
    });
});
