<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Backup;

use Illuminate\Filesystem\FilesystemAdapter;
use Illuminate\Support\Facades\Storage;
use Modules\Telemetry\Settings\BackupSettings;
use RuntimeException;

/**
 * The backup destination as a runtime disk (docs/16 C25, decision 8-4): local `storage/app/backups`, S3-compatible or
 * SFTP, from BackupSettings. Archives live under `<path>/` on it.
 */
final class BackupStorage
{
    public const string DISK = 'magicdns-backup';

    public static function disk(BackupSettings $settings): FilesystemAdapter
    {
        $secret = $settings->destination_secret;
        config(['filesystems.disks.'.self::DISK => match ($settings->destination) {
            's3' => [
                'driver' => 's3', 'key' => $settings->s3['key'] ?? null, 'secret' => $secret,
                'region' => ($settings->s3['region'] ?? '') ?: 'us-east-1', 'bucket' => $settings->s3['bucket'] ?? '',
                'endpoint' => ($settings->s3['endpoint'] ?? '') ?: null, 'use_path_style_endpoint' => ($settings->s3['endpoint'] ?? '') !== '',
                'throw' => true,
            ],
            'sftp' => [
                'driver' => 'sftp', 'host' => $settings->sftp['host'] ?? '', 'port' => (int) ($settings->sftp['port'] ?? 22),
                'username' => $settings->sftp['username'] ?? '', 'timeout' => 30, 'throw' => true,
                ...(str_contains((string) $secret, 'PRIVATE KEY') ? ['privateKey' => $secret] : ['password' => $secret]),
            ],
            default => ['driver' => 'local', 'root' => storage_path('app/backups'), 'throw' => true],
        }]);
        Storage::forgetDisk(self::DISK);

        return Storage::disk(self::DISK);
    }

    /**
     * Copies an archive of the destination to a local file (restore).
     */
    public static function fetch(BackupSettings $settings, string $path, string $local): void
    {
        $source = self::disk($settings)->readStream($path);
        $target = fopen($local, 'wb');
        if (! is_resource($source) || $target === false) {
            throw new RuntimeException(__('Backup file not found: :path', ['path' => $path]));
        }
        stream_copy_to_stream($source, $target);
        fclose($source);
        fclose($target);
    }

    /**
     * Folder of the archives inside the destination.
     */
    public static function folder(BackupSettings $settings): string
    {
        return trim(str_replace('\\', '/', $settings->path), '/') ?: 'magicdns';
    }
}
