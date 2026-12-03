<?php

declare(strict_types=1);

use App\Http\Middleware\EnsureSetupOpen;
use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Core\Http\Controllers\AccessLogController;
use Modules\Core\Http\Controllers\ApiTokenController;
use Modules\Core\Http\Controllers\AuditController;
use Modules\Core\Http\Controllers\BugReportController;
use Modules\Core\Http\Controllers\InvitationController;
use Modules\Core\Http\Controllers\NotificationController;
use Modules\Core\Http\Controllers\PaletteSearchController;
use Modules\Core\Http\Controllers\PreferencesController;
use Modules\Core\Http\Controllers\ProfileController;
use Modules\Core\Http\Controllers\RoleController;
use Modules\Core\Http\Controllers\SessionController;
use Modules\Core\Http\Controllers\SettingsController;
use Modules\Core\Http\Controllers\SetupController;
use Modules\Core\Http\Controllers\SsoController;
use Modules\Core\Http\Controllers\TeamController;
use Modules\Core\Http\Controllers\UserController;
use Modules\Core\Http\Controllers\WebAuthnController;

// Setup wizard (docs/16 C20): only while not installed (404 afterwards).
Route::middleware(EnsureSetupOpen::class)->prefix('setup')->name('setup.')->group(function (): void {
    Route::get('/', [SetupController::class, 'show'])->name('show');
    Route::post('database/test', [SetupController::class, 'testDatabase'])->name('database.test')->middleware('throttle:20,1');
    Route::post('database', [SetupController::class, 'saveDatabase'])->name('database.save')->middleware('throttle:10,1');
    Route::post('mail/test', [SetupController::class, 'testMail'])->name('mail.test')->middleware('throttle:10,1');
    Route::post('driver/test', [SetupController::class, 'testDriver'])->name('driver.test')->middleware('throttle:10,1');
    Route::post('two-factor', [SetupController::class, 'twoFactor'])->name('two-factor')->middleware('throttle:10,1');
    Route::post('two-factor/confirm', [SetupController::class, 'confirmTwoFactor'])->name('two-factor.confirm')->middleware('throttle:two-factor');
    Route::post('/', [SetupController::class, 'store'])->name('store')->middleware('throttle:10,1');
    Route::post('restore', [SetupController::class, 'restore'])->name('restore')->middleware('throttle:5,1');
});

// SAML 2.0 (docs/16 C21). The ACS is CSRF-exempt (bootstrap/app.php): the IdP posts it.
Route::middleware('guest')->group(function (): void {
    Route::get('sso/login', [SsoController::class, 'login'])->name('sso.login');
    Route::post('sso/acs', [SsoController::class, 'acs'])->name('sso.acs')->middleware('throttle:30,1');
    // Second factor with a security key, after the password (docs/16 C28).
    Route::post('two-factor-challenge/webauthn/options', [WebAuthnController::class, 'challengeOptions'])->name('two-factor.webauthn.options')->middleware('throttle:two-factor');
    Route::post('two-factor-challenge/webauthn', [WebAuthnController::class, 'challenge'])->name('two-factor.webauthn')->middleware('throttle:two-factor');
});
Route::get('sso/metadata', [SsoController::class, 'metadata'])->name('sso.metadata');

// Invitation links (docs/16 C27): signed, 72 h.
Route::middleware(['guest', 'signed'])->group(function (): void {
    Route::get('invitations/{user}', [InvitationController::class, 'show'])->name('invitations.show');
    Route::post('invitations/{user}', [InvitationController::class, 'accept'])->name('invitations.accept')->middleware('throttle:10,1');
});

Route::middleware('auth')->group(function (): void {
    // The Overview (`/`, route `dashboard`) lives in the Telemetry module.

    Route::get('profile', [ProfileController::class, 'show'])->name('profile')->middleware('password.confirm');
    Route::put('profile/details', [ProfileController::class, 'update'])->name('profile.details.update');
    Route::get('profile/zones', [ProfileController::class, 'zones'])->name('profile.zones')->middleware('throttle:120,1');
    Route::post('profile/favorites', [ProfileController::class, 'favorite'])->name('profile.favorites.store');
    Route::delete('profile/favorites/{zone}', [ProfileController::class, 'unfavorite'])->name('profile.favorites.destroy');
    Route::delete('profile/sessions', [SessionController::class, 'destroyOthers'])->name('profile.sessions.destroy-others');
    Route::delete('profile/sessions/{key}', [SessionController::class, 'destroy'])->name('profile.sessions.destroy');

    Route::post('profile/tokens', [ApiTokenController::class, 'store'])->name('profile.tokens.store')->middleware('throttle:sensitive');
    Route::delete('profile/tokens/{tokenId}', [ApiTokenController::class, 'destroy'])->name('profile.tokens.destroy');

    Route::middleware('password.confirm')->group(function (): void {
        Route::post('webauthn/register/options', [WebAuthnController::class, 'registerOptions'])->name('webauthn.register.options');
        Route::post('webauthn/register', [WebAuthnController::class, 'register'])->name('webauthn.register');
        Route::delete('webauthn/{credential}', [WebAuthnController::class, 'destroy'])->name('webauthn.destroy');
    });

    // Notification center (docs/16 C39).
    Route::get('notifications', [NotificationController::class, 'index'])->name('notifications.index');
    Route::post('notifications/read-all', [NotificationController::class, 'readAll'])->name('notifications.read-all');
    Route::post('notifications/{id}/read', [NotificationController::class, 'read'])->name('notifications.read');

    // Report a problem (docs/16 C40).
    Route::get('bug-reports', [BugReportController::class, 'index'])->name('bug-reports.index');
    Route::post('bug-reports', [BugReportController::class, 'store'])->name('bug-reports.store')->middleware('throttle:10,1');

    // Command Palette lookup: any signed-in user; results are filtered by permission and team scope.
    Route::get('palette/search', PaletteSearchController::class)->name('palette.search')->middleware('throttle:120,1');

    Route::put('preferences', [PreferencesController::class, 'update'])->name('preferences.update');

    Route::get('audit', [AuditController::class, 'index'])->name('audit.index')->can(Permission::AuditView->value);
    Route::get('audit/export', [AuditController::class, 'export'])->name('audit.export')->can(Permission::AuditView->value)->middleware(['throttle:10,1', 'audit.read:audit_export']);
    // audit.view or settings.manage (Settings › Logs e retenção), checked by the controller.
    Route::post('audit/verify', [AuditController::class, 'verify'])->name('audit.verify')->middleware('throttle:6,1');

    // Panel access log (docs/16 C22).
    Route::middleware('can:'.Permission::AuditView->value)->group(function (): void {
        Route::get('access-log', [AccessLogController::class, 'index'])->name('access-log.index');
        Route::get('access-log/export', [AccessLogController::class, 'export'])->name('access-log.export')->middleware(['throttle:10,1', 'audit.read:access_log_export']);
    });

    Route::middleware('can:'.Permission::UsersManage->value)->prefix('users')->name('users.')->group(function (): void {
        Route::get('/', [UserController::class, 'index'])->name('index');
        Route::post('/', [UserController::class, 'store'])->name('store');
        Route::get('{user}', [UserController::class, 'show'])->name('show');
        Route::put('{user}', [UserController::class, 'update'])->name('update');
        Route::delete('{user}', [UserController::class, 'destroy'])->name('destroy');
        Route::post('{user}/invite', [UserController::class, 'invite'])->name('invite')->middleware('throttle:sensitive');
        Route::post('{user}/suspend', [UserController::class, 'suspend'])->name('suspend');
        Route::post('{user}/reactivate', [UserController::class, 'reactivate'])->name('reactivate');
        Route::post('{user}/reset-password', [UserController::class, 'resetPassword'])->name('reset-password')->middleware('throttle:sensitive');
        Route::post('{user}/reset-two-factor', [UserController::class, 'resetTwoFactor'])->name('reset-two-factor');
        Route::delete('{user}/sessions/{key?}', [SessionController::class, 'destroyForUser'])->name('sessions.destroy');
        Route::delete('{user}/tokens/{tokenId}', [UserController::class, 'revokeToken'])->name('tokens.destroy');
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
        Route::post('settings/sso/test', [SsoController::class, 'test'])->name('settings.sso.test')->middleware('throttle:10,1');
        Route::post('settings/notifications/test', [NotificationController::class, 'test'])->name('settings.notifications.test')->middleware('throttle:10,1');
        // Only the groups this controller edits (settings classes with a static rules(), docs/16 §5.2): module pages
        // such as /settings/zones or /settings/logs are never shadowed, whatever the registration order.
        Route::get('settings/{group}', [SettingsController::class, 'show'])->name('settings.group.edit')->whereIn('group', SettingsController::groups());
        Route::put('settings/{group}', [SettingsController::class, 'save'])->name('settings.group.update')->whereIn('group', SettingsController::groups());
    });
});
