<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Http\Controllers\Api\AuditController;
use Modules\Core\Http\Controllers\Api\TokenController;

// Prefix /api/v1, auth:sanctum + throttle:api-v1 (RouteServiceProvider). Token ability AND RBAC permission.
Route::get('audit', [AuditController::class, 'index'])->name('audit.index')->middleware(ApiAbility::AuditRead->middleware());

// Own API tokens (docs/08 "Gestão de tokens"; Terraform provider / Ansible collection).
Route::middleware(ApiAbility::TokensManage->middleware())->group(function (): void {
    Route::get('tokens', [TokenController::class, 'index'])->name('tokens.index');
    Route::post('tokens', [TokenController::class, 'store'])->name('tokens.store')->middleware('throttle:sensitive');
    Route::delete('tokens/{token}', [TokenController::class, 'destroy'])->name('tokens.destroy');
});
