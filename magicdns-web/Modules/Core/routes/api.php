<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Http\Controllers\Api\AuditController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Token ability AND RBAC permission.
Route::get('audit', [AuditController::class, 'index'])->name('audit.index')->middleware(ApiAbility::AuditRead->middleware());
