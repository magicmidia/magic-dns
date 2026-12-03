<?php

declare(strict_types=1);

namespace Modules\Core\Settings;

use Spatie\LaravelSettings\Settings;

class LogSettings extends Settings
{
    /** Hash-chain new activity_log rows (docs/16 C12). */
    public bool $audit_hash_chain;

    /** Days of activity_log kept by the retention job (the only writer allowed past the immutability trigger). */
    public int $audit_retention_days;

    /** Days of system_logs kept (docs/16 C24). */
    public int $system_retention_days;

    /** Revealing a secret (TSIG secret, token) writes an audit row (docs/16 C38). */
    public bool $log_sensitive_reads;

    /** Log export (docs/16 C38): off until a destination is configured. */
    public bool $export_enabled;

    /** syslog_tls | http_json | file */
    public string $export_destination;

    /** host:port (syslog_tls), https URL (http_json) or absolute file path (file). */
    public string $export_address;

    /** json | cef | rfc5424 */
    public string $export_format;

    /** @var list<string> subset of queries | audit | access */
    public array $export_streams;

    /** @var array<string, string> last exported position per stream (ExportLogsJob) */
    public array $export_cursors;

    public static function group(): string
    {
        return 'logs';
    }
}
