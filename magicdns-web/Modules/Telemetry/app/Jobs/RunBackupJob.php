<?php

declare(strict_types=1);

namespace Modules\Telemetry\Jobs;

use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Modules\Telemetry\Actions\RunBackupAction;
use Modules\Telemetry\Settings\BackupSettings;
use Throwable;

/**
 * Scheduled (BackupSettings.frequency) or "back up now" (docs/16 C25). One at a time; failures land in backup_runs.
 */
final class RunBackupJob implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    public int $tries = 1;

    public int $timeout = 3600;

    public int $uniqueFor = 3600;

    public function __construct(public string $trigger = 'schedule', public ?string $userId = null) {}

    public function handle(RunBackupAction $backup): void
    {
        $backup->handle($this->trigger, $this->userId);
    }

    /**
     * Cron of the schedule; daily at 03:00 until the settings can be read (fresh install).
     */
    public static function cron(): string
    {
        try {
            $frequency = app(BackupSettings::class)->frequency;
        } catch (Throwable) {
            $frequency = 'daily';
        }

        return match ($frequency) {
            'every_6_hours' => '0 */6 * * *',
            'weekly' => '0 3 * * 0',
            default => '0 3 * * *',
        };
    }

    public static function scheduled(): bool
    {
        return rescue(fn (): bool => app(BackupSettings::class)->enabled, false, report: false);
    }
}
