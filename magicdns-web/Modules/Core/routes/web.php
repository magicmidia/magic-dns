<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Inertia\Inertia;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\ApiTokenController;
use Modules\Core\Http\Controllers\AuditController;
use Modules\Core\Http\Controllers\PaletteSearchController;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Http\Controllers\RoleController;
use Modules\Core\Http\Controllers\SettingsController;
use Modules\Core\Http\Controllers\TeamController;
use Modules\Core\Http\Controllers\UserController;

Route::middleware('auth')->group(function (): void {
    // The Overview (`/`, route `dashboard`) lives in the Telemetry module.

    Route::get('profile', fn (Request $request) => Inertia::render('Core::Profile', [
        'twoFactorPending' => $request->user()->two_factor_secret !== null
            && $request->user()->two_factor_confirmed_at === null,
        ...ApiTokenController::props($request->user()),
    ]))->name('profile')->middleware('password.confirm');

    Route::post('profile/tokens', [ApiTokenController::class, 'store'])->name('profile.tokens.store')->middleware('throttle:sensitive');
    Route::delete('profile/tokens/{tokenId}', [ApiTokenController::class, 'destroy'])->name('profile.tokens.destroy');

    // Command Palette lookup: any signed-in user; results are filtered by permission and team scope.
    Route::get('palette/search', PaletteSearchController::class)->name('palette.search')->middleware('throttle:120,1');

    Route::put('preferences', [PreferencesController::class, 'update'])->name('preferences.update');

    Route::get('audit', [AuditController::class, 'index'])->name('audit.index')->can(Permission::AuditView->value);

    Route::middleware('can:'.Permission::UsersManage->value)->prefix('users')->name('users.')->group(function (): void {
        Route::get('/', [UserController::class, 'index'])->name('index');
        Route::post('/', [UserController::class, 'store'])->name('store');
        Route::put('{user}', [UserController::class, 'update'])->name('update');
        Route::delete('{user}', [UserController::class, 'destroy'])->name('destroy');
    });

    // Role × permission matrix (docs/16 C27); admin is immutable.
    Route::put('roles/{role}/permissions', [RoleController::class, 'update'])->name('roles.permissions.update')
        ->can(Permission::UsersManage->value);

    Route::middleware('can:'.Permission::UsersManage->value)->prefix('teams')->name('teams.')->group(function (): void {
        Route::get('/', [TeamController::class, 'index'])->name('index');
        Route::post('/', [TeamController::class, 'store'])->name('store');
        Route::put('{team}', [TeamController::class, 'update'])->name('update');
        Route::delete('{team}', [TeamController::class, 'destroy'])->name('destroy');
    });

    Route::middleware('can:'.Permission::SettingsManage->value)->group(function (): void {
        Route::get('settings', [SettingsController::class, 'edit'])->name('settings.edit');
        Route::put('settings', [SettingsController::class, 'update'])->name('settings.update');
    });
});
