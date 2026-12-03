<?php

declare(strict_types=1);

namespace Modules\Core\Contracts;

/**
 * "Restaurar backup" mode of the setup wizard (docs/16 C20, M-SETUP): implemented by Telemetry with the restore that
 * Settings › Backup and `magicdns:backup:restore` use (same driver, same APP_KEY, migrations first).
 */
interface BackupRestore
{
    /**
     * Restores a local archive over the current (usually empty) database.
     *
     * @return array{ok: bool, error: string|null, zones: int, records: int}
     */
    public function restore(string $zipPath, ?string $password): array;
}
