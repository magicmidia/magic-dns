<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Modules\Core\Support\Dialect;
use Modules\Telemetry\Models\BackupRun;
use Modules\Telemetry\Support\Backup\DatabaseDump;
use RuntimeException;
use Spatie\Permission\PermissionRegistrar;
use Throwable;
use ZipArchive;

/**
 * Restores a backup archive (docs/16 C25) over the current data, also on an empty database (migrations run first).
 * Refused when the archive comes from another database driver, from a newer version, or (without $force) from an
 * instance with another APP_KEY. The panel is put in maintenance by the callers (job / command).
 */
final class RestoreBackupAction
{
    /**
     * @return BackupRun the restore run (status ok, or failed with the reason)
     */
    public function handle(string $zipPath, ?string $password, bool $force, string $trigger, ?string $userId = null): BackupRun
    {
        $tmp = storage_path('app/backup-restore/'.Str::ulid());
        $started = now();
        $error = null;
        $counts = [];

        try {
            $manifest = $this->extract($zipPath, $password, $tmp);
            Artisan::call('migrate', ['--force' => true]);
            $this->check($manifest, $force);
            $counts = DatabaseDump::restore($tmp.'/tables', array_keys($manifest['tables']));
            app(PermissionRegistrar::class)->forgetCachedPermissions();
            Artisan::call('settings:clear-cache');
        } catch (Throwable $e) {
            $error = $e->getMessage();
        } finally {
            File::deleteDirectory($tmp);
        }

        // Created after the restore: backup_runs is not part of the data, so the row survives it.
        $run = BackupRun::query()->create([
            'kind' => 'restore', 'trigger' => $trigger, 'status' => $error === null ? 'ok' : 'failed', 'destination' => 'file',
            'path' => basename($zipPath), 'size_bytes' => is_file($zipPath) ? filesize($zipPath) : null,
            'contents' => $error === null ? ['tables' => $counts, 'zones' => $counts['zones'] ?? 0, 'records' => $counts['records'] ?? 0] : null,
            'encrypted' => $password !== null, 'error' => $error, 'user_id' => $userId, 'started_at' => $started, 'finished_at' => now(),
        ]);
        if ($error === null) {
            activity('backup')->withProperties(['file' => basename($zipPath), 'tables' => count($counts)])->log('Backup restored');
        }

        return $run;
    }

    /**
     * @return array{format: int, driver: string, migrations: list<string>, app_key: string, tables: array<string, int>}
     */
    private function extract(string $zipPath, ?string $password, string $tmp): array
    {
        $zip = new ZipArchive;
        if ($zip->open($zipPath) !== true) {
            throw new RuntimeException(__('Not a backup archive.'));
        }
        if ($password !== null && $password !== '') {
            $zip->setPassword($password);
        }
        File::ensureDirectoryExists($tmp);
        $ok = $zip->extractTo($tmp);
        $zip->close();
        $manifest = $ok && is_file($tmp.'/manifest.json') ? json_decode((string) File::get($tmp.'/manifest.json'), true) : null;
        if (! is_array($manifest)) {
            throw new RuntimeException(__('Cannot open the backup: wrong password or damaged file.'));
        }

        /** @var array{format: int, driver: string, migrations: list<string>, app_key: string, tables: array<string, int>} $manifest */
        return $manifest;
    }

    /**
     * @param  array{format: int, driver: string, migrations: list<string>, app_key: string, tables: array<string, int>}  $manifest
     */
    private function check(array $manifest, bool $force): void
    {
        if ($manifest['format'] !== RunBackupAction::FORMAT) {
            throw new RuntimeException(__('Unsupported backup format.'));
        }
        if ($manifest['driver'] !== Dialect::driver()) {
            throw new RuntimeException(__('This backup was made on :driver; restore it on the same database.', ['driver' => $manifest['driver']]));
        }
        $missing = array_diff($manifest['migrations'], DB::table('migrations')->pluck('migration')->all());
        if ($missing !== []) {
            throw new RuntimeException(__('This backup comes from a newer MagicDNS version.'));
        }
        if (! $force && $manifest['app_key'] !== RunBackupAction::keyFingerprint()) {
            throw new RuntimeException(__('This backup was made with another APP_KEY: its secrets would not decrypt. Restore it with the same key.'));
        }
    }
}
