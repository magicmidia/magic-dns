<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Modules\Telemetry\Actions\RestoreBackupAction;
use Modules\Telemetry\Models\BackupRun;
use Modules\Telemetry\Settings\BackupSettings;
use Modules\Telemetry\Support\Backup\BackupStorage;

/**
 * Restore requested on the Web (docs/16 C25): the panel goes into maintenance while it runs (DNS keeps answering:
 * the data plane never depends on the Control Plane). The archive's password is the current BackupSettings one.
 */
final class RestoreBackupJob implements ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $timeout = 3600;

    public function __construct(public string $backupRunId, public ?string $userId = null) {}

    public function handle(RestoreBackupAction $restore, BackupSettings $settings): void
    {
        $backup = BackupRun::query()->findOrFail($this->backupRunId);
        $local = storage_path('app/backup-restore/'.basename((string) $backup->path));
        $password = $backup->encrypted ? $settings->password : null;

        Artisan::call('down', ['--retry' => 60, '--refresh' => 15]);
        try {
            File::ensureDirectoryExists(dirname($local));
            BackupStorage::fetch($settings, (string) $backup->path, $local);
            $run = $restore->handle($local, $password, false, 'manual', $this->userId);
            if ($run->status !== 'ok') {
                Log::channel('system')->error('Restore failed: '.$run->error, ['source' => 'queue']);
            }
        } finally {
            File::delete($local);
            Artisan::call('up');
        }
    }
}
