<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Number;
use Modules\Core\Support\Dialect;
use Modules\Core\Support\Notifier;
use Modules\Telemetry\Models\BackupRun;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Telemetry\Support\Backup\BackupStorage;
use Modules\Telemetry\Support\Backup\DatabaseDump;
use Modules\Zones\Contracts\ZoneExport;
use RuntimeException;
use Spatie\Backup\Config\Config;
use Spatie\Backup\Notifications\EventHandler;
use Spatie\Backup\Tasks\Backup\BackupJobFactory;
use Throwable;

/**
 * One backup (docs/16 C25): data dump + BIND zone files + manifest, zipped (AES-256 with a password) and copied to the
 * destination by spatie/laravel-backup; then archives older than the retention go. Never throws: the run row
 * records the failure (and the system log gets an ERROR).
 */
final readonly class RunBackupAction
{
    public const int FORMAT = 1;

    public function __construct(private BackupSettings $settings, private ZoneExport $zones) {}

    public function handle(string $trigger, ?string $userId = null): BackupRun
    {
        $settings = $this->settings;
        $run = BackupRun::query()->create([
            'kind' => 'backup', 'trigger' => $trigger, 'status' => 'running', 'destination' => $settings->destination,
            'encrypted' => $settings->encrypt, 'user_id' => $userId, 'started_at' => now(),
        ]);
        $staging = storage_path('app/backup-staging/'.$run->id);

        try {
            if ($settings->encrypt && (string) $settings->password === '') {
                throw new RuntimeException(__('Set a backup password or turn encryption off.'));
            }
            File::ensureDirectoryExists($staging.'/tables');
            $tables = DatabaseDump::dump($staging.'/tables', $settings->include_keys);
            $files = 0;
            if ($settings->export_bind) {
                foreach ($this->zones->bindFiles() as $name => $text) {
                    File::ensureDirectoryExists(dirname($staging.'/zones/'.$name));
                    File::put($staging.'/zones/'.$name, $text);
                    $files++;
                }
            }
            File::put($staging.'/manifest.json', json_encode([
                'format' => self::FORMAT,
                'version' => config('app.version'),
                'driver' => Dialect::driver(),
                'created_at' => now()->toIso8601ZuluString(),
                'migrations' => DB::table('migrations')->orderBy('id')->pluck('migration')->all(),
                'app_key' => self::keyFingerprint(),
                'include_keys' => $settings->include_keys,
                'tables' => $tables,
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

            $filename = 'magicdns-'.now()->utc()->format('Y-m-d-His').'.zip';
            $disk = BackupStorage::disk($settings);
            $this->zip($staging, $filename, $settings->encrypt ? (string) $settings->password : null);
            $path = BackupStorage::folder($settings).'/'.$filename;

            $run->update([
                'status' => 'ok', 'path' => $path, 'size_bytes' => $disk->size($path), 'finished_at' => now(),
                'contents' => [
                    'tables' => $tables, 'zones' => $tables['zones'] ?? 0, 'records' => $tables['records'] ?? 0,
                    'keys' => $settings->include_keys, 'bind' => $settings->export_bind, 'bind_files' => $files,
                ],
            ]);
            $this->prune();
            // Notification center (docs/16 C39): `backup_done` / `backup_failed` are always on.
            Notifier::send('backup_done', __('Backup completed'), __('Backup :file saved (:size).', ['file' => $filename, 'size' => Number::fileSize((int) $run->size_bytes)]),
                url('/settings/backup'), subject: (string) $run->id);
        } catch (Throwable $e) {
            $run->update(['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 2000), 'finished_at' => now()]);
            Log::channel('system')->error('Backup failed: '.$e->getMessage(), ['source' => 'scheduler']);
            // `backup_failed` is always on, to the same audience as `backup_done`.
            rescue(fn () => Notifier::send('backup_failed', __('Backup failed'), (string) $run->error, url('/settings/backup'), subject: (string) $run->id, severity: 'crit'));
        } finally {
            File::deleteDirectory($staging);
        }

        return $run;
    }

    /**
     * First 16 hex of sha256(APP_KEY): settings secrets and DNSSEC/TSIG keys only decrypt under the same key.
     */
    public static function keyFingerprint(): string
    {
        return substr(hash('sha256', (string) config('app.key')), 0, 16);
    }

    private function zip(string $staging, string $filename, ?string $password): void
    {
        $base = config('backup.backup');
        $config = Config::fromArray(['backup' => [
            'name' => BackupStorage::folder($this->settings),
            'source' => [
                'files' => ['include' => [$staging], 'exclude' => [], 'follow_links' => false, 'ignore_unreadable_directories' => false, 'relative_path' => $staging],
                'databases' => [],
            ],
            'destination' => [...$base['destination'], 'disks' => [BackupStorage::DISK], 'filename_prefix' => '', 'continue_on_failure' => false],
            'password' => $password,
            'encryption' => 'default',
        ]]);

        // Zip reads the scoped Config; spatie's own mail notifications stay off (backup_runs + system log instead).
        app()->instance(Config::class, $config);
        EventHandler::disable();
        try {
            BackupJobFactory::createFromConfig($config)->disableSignals()->setFilename($filename)->run();
        } finally {
            EventHandler::enable();
            Config::rebind();
        }
    }

    /**
     * Backups older than the retention go (file and row); the newest good one always stays.
     */
    private function prune(): void
    {
        $newest = BackupRun::query()->where('kind', 'backup')->where('status', 'ok')->latest('started_at')->value('id');
        $old = BackupRun::query()->where('kind', 'backup')->where('started_at', '<', now()->subDays($this->settings->retention_days))
            ->whereKeyNot($newest)->get();
        $disk = BackupStorage::disk($this->settings);
        foreach ($old as $run) {
            // Archives on a former destination are left there: only the row goes.
            if ($run->path !== null && $run->destination === $this->settings->destination) {
                rescue(fn () => $disk->delete($run->path), report: false);
            }
            $run->delete();
        }
    }
}
