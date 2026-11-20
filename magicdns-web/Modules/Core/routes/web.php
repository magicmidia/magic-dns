<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Inertia\Inertia;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\ApiTokenController;
use Modules\Core\Http\Controllers\SettingsController;
use Modules\Core\Http\Controllers\UserController;

Route::middleware('auth')->group(function (): void {
    // Overview placeholder until Telemetry (Onda 7) provides the real KPIs.
    Route::get('/', fn () => Inertia::render('Core::Dashboard'))->name('dashboard');

    Route::get('profile', fn (Request $request) => Inertia::render('Core::Profile', [
        'twoFactorPending' => $request->user()->two_factor_secret !== null
            && $request->user()->two_factor_confirmed_at === null,
        ...ApiTokenController::props($request->user()),
    ]))->name('profile')->middleware('password.confirm');

    Route::post('profile/tokens', [ApiTokenController::class, 'store'])->name('profile.tokens.store');
    Route::delete('profile/tokens/{tokenId}', [ApiTokenController::class, 'destroy'])->name('profile.tokens.destroy');

    Route::middleware('can:'.Permission::UsersManage->value)->prefix('users')->name('users.')->group(function (): void {
        Route::get('/', [UserController::class, 'index'])->name('index');
        Route::post('/', [UserController::class, 'store'])->name('store');
        Route::put('{user}', [UserController::class, 'update'])->name('update');
        Route::delete('{user}', [UserController::class, 'destroy'])->name('destroy');
    });

    Route::middleware('can:'.Permission::SettingsManage->value)->group(function (): void {
        Route::get('settings', [SettingsController::class, 'edit'])->name('settings.edit');
        Route::put('settings', [SettingsController::class, 'update'])->name('settings.update');
    });
});
