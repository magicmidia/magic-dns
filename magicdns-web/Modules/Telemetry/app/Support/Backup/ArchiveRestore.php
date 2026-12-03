<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Backup;

use Modules\Core\Contracts\BackupRestore;
use Modules\Telemetry\Actions\RestoreBackupAction;
use SensitiveParameter;

/**
 * Setup wizard restore (docs/16 C20): RestoreBackupAction without `force`, so an archive from another APP_KEY is
 * refused instead of leaving secrets that cannot be decrypted. No maintenance mode: nobody uses a panel in setup.
 */
final readonly class ArchiveRestore implements BackupRestore
{
    public function __construct(private RestoreBackupAction $restore) {}

    public function restore(string $zipPath, #[SensitiveParameter] ?string $password): array
    {
        $run = $this->restore->handle($zipPath, $password, false, 'setup');

        return [
            'ok' => $run->status === 'ok', 'error' => $run->error,
            'zones' => (int) ($run->contents['zones'] ?? 0), 'records' => (int) ($run->contents['records'] ?? 0),
        ];
    }
}
