<?php

declare(strict_types=1);

namespace Modules\Telemetry\Settings;

use Spatie\LaravelSettings\Settings;

/**
 * Backups of the instance (docs/16 C25, screen M-CFG-BKP). Secrets are encrypted at rest with APP_KEY.
 */
class BackupSettings extends Settings
{
    public const array FREQUENCIES = ['daily', 'every_6_hours', 'weekly'];

    public const array DESTINATIONS = ['local', 's3', 'sftp'];

    public bool $enabled;

    /** daily (03:00) | every_6_hours | weekly (Sunday 03:00) */
    public string $frequency;

    public int $retention_days;

    /** local | s3 | sftp */
    public string $destination;

    /** Folder inside the destination (local: under storage/app/backups). */
    public string $path;

    /** @var array<string, string> S3-compatible bucket, region, endpoint (optional) and access key. */
    public array $s3;

    /** @var array<string, string> SFTP host, port and username. */
    public array $sftp;

    /** S3 secret key, or SFTP password / private key (PEM). */
    public ?string $destination_secret;

    /** AES-256 archive; the password never goes to the destination. */
    public bool $encrypt;

    public ?string $password;

    /** DNSSEC private keys and TSIG secrets; without them DNSSEC zones are re-keyed after a restore. */
    public bool $include_keys;

    /** One BIND zone file per zone, readable outside MagicDNS. */
    public bool $export_bind;

    public static function group(): string
    {
        return 'backup';
    }

    /**
     * @return list<string>
     */
    public static function encrypted(): array
    {
        return ['destination_secret', 'password'];
    }
}
