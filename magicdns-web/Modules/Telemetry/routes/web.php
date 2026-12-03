<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Http\Controllers\AlertingController;
use Modules\Telemetry\Http\Controllers\BackupController;
use Modules\Telemetry\Http\Controllers\IncidentController;
use Modules\Telemetry\Http\Controllers\IntegrationController;
use Modules\Telemetry\Http\Controllers\LogSettingsController;
use Modules\Telemetry\Http\Controllers\OverviewController;
use Modules\Telemetry\Http\Controllers\PublicApiController;
use Modules\Telemetry\Http\Controllers\PublicApiKeyController;
use Modules\Telemetry\Http\Controllers\QueryLogController;
use Modules\Telemetry\Http\Controllers\SystemLogController;
use Modules\Telemetry\Http\Controllers\WebhookController;
use Modules\Telemetry\Support\Integrations\IntegrationTypes;

Route::middleware('auth')->group(function (): void {
    // Home: everyone signed in; the KPIs need telemetry.view (checked by the controller).
    Route::get('/', OverviewController::class)->name('dashboard');

    Route::middleware('can:'.Permission::TelemetryView->value)->group(function (): void {
        Route::get('logs', [QueryLogController::class, 'index'])->name('telemetry.logs');
        Route::get('logs/rows', [QueryLogController::class, 'rows'])->name('telemetry.logs.rows');
        Route::get('logs/export', [QueryLogController::class, 'export'])->name('telemetry.logs.export')->middleware(['throttle:10,1', 'audit.read:query_log_export']);
        Route::get('incidents', [IncidentController::class, 'index'])->name('telemetry.incidents');
        Route::get('incidents/latest', [IncidentController::class, 'latest'])->name('telemetry.incidents.latest');
    });

    // System logs (docs/16 C24).
    Route::middleware('can:'.Permission::LogsSystemView->value)->prefix('system-logs')->name('telemetry.system-logs')->group(function (): void {
        Route::get('/', [SystemLogController::class, 'index']);
        Route::get('rows', [SystemLogController::class, 'rows'])->name('.rows');
        Route::get('export', [SystemLogController::class, 'export'])->name('.export')->middleware(['throttle:10,1', 'audit.read:system_log_export']);
    });

    // Settings › Logs and retention (docs/16 C38).
    Route::middleware('can:'.Permission::SettingsManage->value)->prefix('settings/logs')->name('telemetry.log-settings')->group(function (): void {
        Route::get('/', [LogSettingsController::class, 'index']);
        Route::put('/', [LogSettingsController::class, 'update'])->name('.update');
        Route::post('export/test', [LogSettingsController::class, 'test'])->name('.test')->middleware('throttle:sensitive');
    });

    // Integrations & APIs › Query APIs, API keys, Webhooks (docs/16 C30).
    Route::middleware('can:'.Permission::SettingsManage->value)->prefix('integrations')->name('telemetry.')->group(function (): void {
        Route::get('apis', [PublicApiController::class, 'index'])->name('public-apis');
        Route::post('apis', [PublicApiController::class, 'store'])->name('public-apis.store');
        Route::put('apis/{api}', [PublicApiController::class, 'update'])->name('public-apis.update');
        Route::delete('apis/{api}', [PublicApiController::class, 'destroy'])->name('public-apis.destroy');
        Route::post('apis/{api}/console', [PublicApiController::class, 'console'])->name('public-apis.console');
        Route::get('api-keys', [PublicApiKeyController::class, 'index'])->name('api-keys');
        Route::post('api-keys', [PublicApiKeyController::class, 'store'])->name('api-keys.store')->middleware('throttle:sensitive');
        Route::put('api-keys/{key}', [PublicApiKeyController::class, 'update'])->name('api-keys.update');
        Route::post('api-keys/{key}/revoke', [PublicApiKeyController::class, 'revoke'])->name('api-keys.revoke');
        Route::delete('api-keys/{key}', [PublicApiKeyController::class, 'destroy'])->name('api-keys.destroy');
        Route::get('webhooks', [WebhookController::class, 'index'])->name('webhooks');
        Route::post('webhooks', [WebhookController::class, 'store'])->name('webhooks.store');
        Route::put('webhooks/{webhook}', [WebhookController::class, 'update'])->name('webhooks.update');
        Route::delete('webhooks/{webhook}', [WebhookController::class, 'destroy'])->name('webhooks.destroy');
        Route::post('webhooks/{webhook}/test', [WebhookController::class, 'test'])->name('webhooks.test')->middleware('throttle:sensitive');
    });

    // Integrations & APIs › Integrations (docs/16 C29).
    Route::middleware('can:'.Permission::SettingsManage->value)->prefix('integrations')->name('telemetry.integrations')->group(function (): void {
        Route::get('/', [IntegrationController::class, 'index']);
        Route::put('destinations', [IntegrationController::class, 'destinations'])->name('.destinations');
        Route::put('{type}', [IntegrationController::class, 'update'])->name('.update')->middleware('throttle:sensitive')->whereIn('type', IntegrationTypes::TYPES);
        Route::post('{type}/test', [IntegrationController::class, 'test'])->name('.test')->middleware('throttle:sensitive')->whereIn('type', IntegrationTypes::TYPES);
        Route::post('{type}/sync', [IntegrationController::class, 'sync'])->name('.sync')->middleware('throttle:sensitive')->whereIn('type', ['zabbix', 'grafana']);
        Route::delete('{type}', [IntegrationController::class, 'destroy'])->name('.destroy')->whereIn('type', IntegrationTypes::TYPES);
        Route::post('{type}/deletions/{zoneId}', [IntegrationController::class, 'decideDeletion'])->name('.deletions.decide')->whereIn('type', IntegrationTypes::TYPES);
    });

    // Settings › Backup (docs/16 C25).
    Route::middleware('can:'.Permission::SettingsManage->value)->prefix('settings/backup')->name('telemetry.backup')->group(function (): void {
        Route::get('/', [BackupController::class, 'index']);
        Route::put('/', [BackupController::class, 'update'])->name('.update');
        Route::post('run', [BackupController::class, 'run'])->name('.run')->middleware('throttle:sensitive');
        Route::get('runs/{run}/download', [BackupController::class, 'download'])->name('.download')->middleware('audit.read:backup_download');
        Route::post('runs/{run}/restore', [BackupController::class, 'restore'])->name('.restore')->middleware('throttle:sensitive');
    });

    Route::middleware('can:'.Permission::IncidentsManage->value)->prefix('incidents/{incident}')->name('telemetry.incidents.')->group(function (): void {
        Route::post('ack', [IncidentController::class, 'acknowledge'])->name('ack');
        Route::post('resolve', [IncidentController::class, 'resolve'])->name('resolve');
        Route::post('comments', [IncidentController::class, 'comment'])->name('comment');
        Route::post('node/{action}', [IncidentController::class, 'nodeAction'])->whereIn('action', ['isolate', 'resync'])->name('node');
    });

    Route::middleware('can:'.Permission::NotificationsManage->value)->name('telemetry.')->group(function (): void {
        Route::get('alerting', [AlertingController::class, 'index'])->name('alerting');
        Route::post('alerting/channels', [AlertingController::class, 'store'])->name('channels.store');
        Route::put('alerting/channels/{channel}', [AlertingController::class, 'update'])->name('channels.update');
        Route::delete('alerting/channels/{channel}', [AlertingController::class, 'destroy'])->name('channels.destroy');
        Route::post('alerting/channels/{channel}/test', [AlertingController::class, 'test'])->name('channels.test');
        Route::put('alerting/rules/{rule}', [AlertingController::class, 'updateRule'])->name('rules.update');
        Route::put('alerting/retention', [AlertingController::class, 'updateRetention'])->name('retention.update');
    });
});
