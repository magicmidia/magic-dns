<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Inertia\Inertia;

Route::middleware('auth')->group(function (): void {
    // Overview placeholder until Telemetry (Onda 7) provides the real KPIs.
    Route::get('/', fn () => Inertia::render('Core::Dashboard'))->name('dashboard');
    Route::get('profile', fn () => Inertia::render('Core::Profile'))->name('profile')->middleware('password.confirm');
});
