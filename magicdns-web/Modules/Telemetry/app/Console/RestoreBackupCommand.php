<?php

declare(strict_types=1);

namespace Modules\Telemetry\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Modules\Telemetry\Actions\RestoreBackupAction;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Telemetry\Support\Backup\BackupStorage;
use Throwable;

/**
 * `magicdns:backup:restore {file}` (docs/16 C25): a local archive, or a path on the backup destination. Works on an
 * empty database (setup "restore" mode): the migrations run first.
 */
final class RestoreBackupCommand extends Command
{
    protected $signature = 'magicdns:backup:restore
        {file : Local .zip or path on the backup destination (e.g. magicdns/magicdns-2026-12-03-030000.zip)}
        {--password= : Archive password (default: the one in the backup settings)}
        {--force : Do not ask; also accept an archive made with another APP_KEY}';

    protected $description = 'Restore a MagicDNS backup over the current data (panel in maintenance meanwhile)';

    public function handle(RestoreBackupAction $restore): int
    {
        $file = (string) $this->argument('file');
        $password = $this->option('password');
        $local = $file;
        $downloaded = false;

        if (! is_file($file)) {
            $settings = app(BackupSettings::class);
            $local = storage_path('app/backup-restore/'.basename($file));
            File::ensureDirectoryExists(dirname($local));
            BackupStorage::fetch($settings, $file, $local);
            $downloaded = true;
        }
        if (! is_string($password)) {
            $password = rescue(fn () => app(BackupSettings::class)->password, null, report: false);
        }
        if (! $this->option('force') && ! $this->confirm('Every zone, user and setting will be replaced by the backup. Continue?')) {
            return self::FAILURE;
        }

        Artisan::call('down', ['--retry' => 60]);
        try {
            $run = $restore->handle($local, $password, (bool) $this->option('force'), 'cli');
        } catch (Throwable $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        } finally {
            if ($downloaded) {
                File::delete($local);
            }
            Artisan::call('up');
        }

        if ($run->status !== 'ok') {
            $this->error((string) $run->error);

            return self::FAILURE;
        }
        $this->info(sprintf('Restored %d zone(s), %d record(s).', $run->contents['zones'] ?? 0, $run->contents['records'] ?? 0));

        return self::SUCCESS;
    }
}
