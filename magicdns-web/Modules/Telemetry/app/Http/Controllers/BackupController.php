<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Validation\Rule;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Telemetry\Jobs\RestoreBackupJob;
use Modules\Telemetry\Jobs\RunBackupJob;
use Modules\Telemetry\Models\BackupRun;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Telemetry\Support\Backup\BackupStorage;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * Settings › Backup (M-CFG-BKP, docs/16 C25). Secrets (archive password, S3 secret / SFTP password) are write-only.
 */
final class BackupController
{
    public function index(BackupSettings $settings): Response
    {
        return Inertia::render('Telemetry::Backup', [
            'settings' => [
                ...collect($settings->toArray())->except(['password', 'destination_secret'])->all(),
                'has_password' => (string) $settings->password !== '',
                'has_destination_secret' => (string) $settings->destination_secret !== '',
            ],
            'runs' => BackupRun::query()->latest('started_at')->limit(50)->get()->map(fn (BackupRun $run): array => [
                'id' => $run->id, 'kind' => $run->kind, 'trigger' => $run->trigger, 'status' => $run->status,
                'destination' => $run->destination, 'file' => $run->path === null ? null : basename($run->path), 'size_bytes' => $run->size_bytes,
                'contents' => $run->contents === null ? null : collect($run->contents)->except('tables')->all(),
                'encrypted' => $run->encrypted, 'error' => $run->error,
                'started_at' => $run->started_at->toIso8601ZuluString(), 'finished_at' => $run->finished_at?->toIso8601ZuluString(),
                'downloadable' => $run->kind === 'backup' && $run->status === 'ok' && $run->destination === $settings->destination,
            ]),
            'running' => BackupRun::query()->where('status', 'running')->where('started_at', '>', now()->subHours(2))->exists(),
            'frequencies' => BackupSettings::FREQUENCIES,
            'destinations' => BackupSettings::DESTINATIONS,
        ]);
    }

    public function update(Request $request, BackupSettings $settings): RedirectResponse
    {
        $data = $request->validate([
            'enabled' => ['required', 'boolean'],
            'frequency' => ['required', Rule::in(BackupSettings::FREQUENCIES)],
            'retention_days' => ['required', 'integer', 'between:1,3650'],
            'destination' => ['required', Rule::in(BackupSettings::DESTINATIONS)],
            'path' => ['nullable', 'string', 'max:255', 'regex:/^[A-Za-z0-9._\/-]*$/', 'not_regex:/\.\./'],
            's3' => ['nullable', 'array:bucket,region,endpoint,key'],
            's3.bucket' => ['required_if:destination,s3', 'nullable', 'string', 'max:255'],
            's3.region' => ['nullable', 'string', 'max:64'],
            's3.endpoint' => ['nullable', 'url', 'max:255'],
            's3.key' => ['required_if:destination,s3', 'nullable', 'string', 'max:255'],
            'sftp' => ['nullable', 'array:host,port,username'],
            'sftp.host' => ['required_if:destination,sftp', 'nullable', 'string', 'max:255'],
            'sftp.port' => ['nullable', 'integer', 'between:1,65535'],
            'sftp.username' => ['required_if:destination,sftp', 'nullable', 'string', 'max:255'],
            // Write-only: empty keeps the stored one.
            'destination_secret' => ['nullable', 'string', 'max:10000'],
            'encrypt' => ['required', 'boolean'],
            'password' => ['nullable', 'string', 'min:12', 'max:255'],
            'include_keys' => ['required', 'boolean'],
            'export_bind' => ['required', 'boolean'],
        ]);
        if ($data['encrypt'] && ($data['password'] ?? '') === '' && (string) $settings->password === '') {
            return back()->withErrors(['password' => __('Set a backup password or turn encryption off.')]);
        }

        $settings->fill([
            ...Arr::except($data, ['password', 'destination_secret']),
            'path' => (string) ($data['path'] ?? ''),
            's3' => array_map('strval', array_filter($data['s3'] ?? [], fn ($v) => $v !== null)),
            'sftp' => array_map('strval', array_filter($data['sftp'] ?? [], fn ($v) => $v !== null)),
        ]);
        foreach (['password', 'destination_secret'] as $secret) {
            if (($data[$secret] ?? '') !== '') {
                $settings->{$secret} = $data[$secret];
            }
        }
        $settings->save();

        return back()->with('success', __('Backup settings saved.'));
    }

    public function run(Request $request): RedirectResponse
    {
        RunBackupJob::dispatch('manual', $request->user()?->getKey());

        return back()->with('success', __('Backup started.'));
    }

    public function download(BackupRun $run, BackupSettings $settings): StreamedResponse
    {
        abort_unless($run->kind === 'backup' && $run->status === 'ok' && $run->path !== null && $run->destination === $settings->destination, 404);

        return BackupStorage::disk($settings)->download($run->path, basename($run->path));
    }

    /**
     * Needs the user's password (docs/16 C25); the restore runs in a job with the panel in maintenance.
     */
    public function restore(Request $request, BackupRun $run): RedirectResponse
    {
        $request->validate(['password' => ['required', 'current_password']]);
        abort_unless($run->kind === 'backup' && $run->status === 'ok' && $run->path !== null, 404);

        RestoreBackupJob::dispatch($run->id, $request->user()?->getKey());

        return back()->with('success', __('Restore started: the panel is in maintenance until it ends.'));
    }
}
