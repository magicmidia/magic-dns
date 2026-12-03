<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Settings\LogSettings;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\Destinations;
use Modules\Telemetry\Support\Logs\LogExporter;
use Throwable;

/**
 * Settings › Logs and retention (M-CFG-LOGS, docs/16 C38). The query log level/sampling/anonymization of the nodes are
 * the `logging` section of the node configuration (C6, `settings/node-config/logging`).
 */
final class LogSettingsController
{
    public function index(LogSettings $logs, TelemetrySettings $telemetry): Response
    {
        return Inertia::render('Telemetry::LogSettings', [
            'settings' => [
                'query_retention_days' => $telemetry->retention_days,
                'audit_retention_days' => $logs->audit_retention_days,
                'audit_hash_chain' => $logs->audit_hash_chain,
                'log_sensitive_reads' => $logs->log_sensitive_reads,
                'system_retention_days' => $logs->system_retention_days,
                'export_enabled' => $logs->export_enabled,
                'export_destination' => $logs->export_destination,
                'export_address' => $logs->export_address,
                'export_format' => $logs->export_format,
                'export_streams' => $logs->export_streams,
            ],
            'exportCursors' => $logs->export_cursors,
            'destinations' => LogExporter::DESTINATIONS,
            'formats' => LogExporter::FORMATS,
            'streams' => LogExporter::STREAMS,
            'nodeLoggingUrl' => route('node-config.show', ['section' => 'logging']),
        ]);
    }

    public function update(Request $request, LogSettings $logs, TelemetrySettings $telemetry): RedirectResponse
    {
        $data = $request->validate([
            'query_retention_days' => ['required', 'integer', 'between:1,90'],
            'audit_retention_days' => ['required', 'integer', 'between:30,3650'],
            'log_sensitive_reads' => ['required', 'boolean'],
            'system_retention_days' => ['required', 'integer', 'between:1,365'],
            ...self::exportRules(),
            'export_enabled' => ['required', 'boolean'],
            'export_streams' => ['present', 'array'],
            'export_streams.*' => [Rule::in(LogExporter::STREAMS)],
        ]);

        $telemetry->retention_days = (int) $data['query_retention_days'];
        $telemetry->save();
        // A new destination or stream set starts from now, not from an old cursor.
        if ($data['export_destination'] !== $logs->export_destination || $data['export_address'] !== $logs->export_address) {
            $logs->export_cursors = [];
        }
        $logs->fill([
            'audit_retention_days' => (int) $data['audit_retention_days'],
            'log_sensitive_reads' => (bool) $data['log_sensitive_reads'],
            'system_retention_days' => (int) $data['system_retention_days'],
            'export_enabled' => (bool) $data['export_enabled'] && $data['export_address'] !== '',
            'export_destination' => $data['export_destination'],
            'export_address' => (string) $data['export_address'],
            'export_format' => $data['export_format'],
            'export_streams' => array_values(array_unique($data['export_streams'])),
        ])->save();
        activity()->withProperties(['export' => $logs->export_enabled ? $logs->export_destination : null])->log('log settings changed');

        return back()->with('success', __('Log settings saved.'));
    }

    /**
     * "Send test event" with the form's values (saved or not).
     */
    public function test(Request $request): RedirectResponse
    {
        $data = $request->validate(self::exportRules());
        if ($data['export_address'] === '') {
            throw ValidationException::withMessages(['export_address' => __('Enter the export address.')]);
        }
        try {
            LogExporter::send($data['export_destination'], $data['export_address'], $data['export_format'], [LogExporter::testEvent()]);
        } catch (Throwable $e) {
            throw ValidationException::withMessages(['export_address' => __('Test event failed: :error', ['error' => $e->getMessage()])]);
        }

        return back()->with('success', __('Test event sent.'));
    }

    /**
     * @return array<string, list<mixed>>
     */
    private static function exportRules(): array
    {
        return [
            'export_destination' => ['required', Rule::in(LogExporter::DESTINATIONS)],
            'export_format' => ['required', Rule::in(LogExporter::FORMATS)],
            'export_address' => ['present', 'nullable', 'string', 'max:500',
                // https URL, [scheme://]host:port, or an absolute path, per destination.
                Rule::when(fn ($input): bool => $input->export_destination === 'http_json', ['nullable', 'url:http,https', Destinations::rule()]),
                Rule::when(fn ($input): bool => $input->export_destination === 'syslog_tls', ['nullable', 'regex:#^((tls|tcp|udp)://)?[A-Za-z0-9.\-\[\]:]+:\d{1,5}$#', Destinations::rule()]),
                Rule::when(fn ($input): bool => $input->export_destination === 'file', ['nullable', 'regex:#^(/|[A-Za-z]:[\\\\/])#']),
            ],
        ];
    }
}
