<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Filtering\Http\Controllers\BlocklistController;
use Modules\Filtering\Http\Controllers\FilteringController;
use Modules\Filtering\Http\Controllers\FilteringSettingsController;
use Modules\Filtering\Http\Controllers\InternalDnsController;
use Modules\Filtering\Http\Controllers\PolicyController;
use Modules\Filtering\Http\Controllers\RewriteController;
use Modules\Filtering\Http\Controllers\RuleController;

Route::middleware('auth')->prefix('filtering')->name('filtering.')->group(function (): void {
    Route::redirect('/', '/filtering/blocklists');
    Route::get('{tab}', [FilteringController::class, 'index'])->whereIn('tab', ['blocklists', 'policies', 'rules'])
        ->name('index')->can(Permission::FilteringView->value);
    Route::post('test', [FilteringController::class, 'test'])->name('test')->can(Permission::FilteringView->value);
    Route::put('settings', [FilteringSettingsController::class, 'update'])->name('settings.update')->can(Permission::FilteringManage->value);
    // Internal DNS (docs/16 C40).
    Route::get('internal-dns', [InternalDnsController::class, 'index'])->name('internal-dns')->can(Permission::FilteringView->value);

    Route::middleware('can:'.Permission::FilteringManage->value)->group(function (): void {
        Route::post('blocklists', [BlocklistController::class, 'store'])->name('blocklists.store');
        Route::post('blocklists/catalog', [BlocklistController::class, 'catalog'])->name('blocklists.catalog');
        Route::put('blocklists/order', [BlocklistController::class, 'reorder'])->name('blocklists.reorder');
        Route::put('blocklists/{blocklist}', [BlocklistController::class, 'update'])->name('blocklists.update');
        Route::put('blocklists/{blocklist}/enabled', [BlocklistController::class, 'toggle'])->name('blocklists.toggle');
        Route::post('blocklists/{blocklist}/refresh', [BlocklistController::class, 'refresh'])->name('blocklists.refresh');
        Route::delete('blocklists/{blocklist}', [BlocklistController::class, 'destroy'])->name('blocklists.destroy');

        Route::post('policies', [PolicyController::class, 'store'])->name('policies.store');
        Route::put('policies/order', [PolicyController::class, 'reorder'])->name('policies.reorder');
        Route::put('policies/{policy}', [PolicyController::class, 'update'])->name('policies.update');
        Route::delete('policies/{policy}', [PolicyController::class, 'destroy'])->name('policies.destroy');

        Route::post('rules', [RuleController::class, 'store'])->name('rules.store');
        Route::put('rules/{rule}', [RuleController::class, 'update'])->name('rules.update');
        Route::delete('rules/{rule}', [RuleController::class, 'destroy'])->name('rules.destroy');

        Route::post('rewrites', [RewriteController::class, 'store'])->name('rewrites.store');
        Route::put('rewrites/{rewrite}', [RewriteController::class, 'update'])->name('rewrites.update');
        Route::delete('rewrites/{rewrite}', [RewriteController::class, 'destroy'])->name('rewrites.destroy');
    });
});
