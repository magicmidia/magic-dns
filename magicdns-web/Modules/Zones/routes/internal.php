<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Zones\Http\Controllers\InternalDynamicUpdateController;

// Prefix /internal/v1, HMAC-signed then throttled (RouteServiceProvider::mapInternalRoutes).
Route::post('zones/{zoneId}/update', InternalDynamicUpdateController::class)->name('zones.update');
