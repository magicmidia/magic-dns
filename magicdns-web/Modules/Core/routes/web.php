<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Inertia\Inertia;

Route::middleware('auth')->group(function (): void {
    // Overview placeholder until Telemetry (Onda 7) provides the real KPIs.
    Route::get('/', fn () => Inertia::render('Core::Dashboard'))->name('dashboard');

    Route::get('profile', fn (Request $request) => Inertia::render('Core::Profile', [
        'twoFactorPending' => $request->user()->two_factor_secret !== null
            && $request->user()->two_factor_confirmed_at === null,
    ]))->name('profile')->middleware('password.confirm');
});
