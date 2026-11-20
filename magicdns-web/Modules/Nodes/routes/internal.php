<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Nodes\Http\Controllers\InternalController;

// Prefix /internal/v1, HMAC-signed then throttled (RouteServiceProvider::mapInternalRoutes, limiters in NodesServiceProvider).
Route::post('certificates/gateway', [InternalController::class, 'gatewayCertificate'])->name('certificates.gateway');
Route::post('nodes/register', [InternalController::class, 'register'])->name('nodes.register')
    ->withoutMiddleware('throttle:internal')->middleware('throttle:internal-register');
Route::post('nodes/{node}/renew', [InternalController::class, 'renew'])->name('nodes.renew');
Route::post('nodes/{node}/heartbeat', [InternalController::class, 'heartbeat'])->name('nodes.heartbeat');
