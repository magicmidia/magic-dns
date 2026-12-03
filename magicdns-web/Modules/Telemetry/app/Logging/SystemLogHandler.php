<?php

declare(strict_types=1);

namespace Modules\Telemetry\Logging;

use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;
use Monolog\Handler\AbstractProcessingHandler;
use Monolog\Level;
use Monolog\LogRecord;
use Throwable;

/**
 * Monolog handler of the `system` log channel (docs/16 C24): the Control Plane's own sources (`app`, `queue`,
 * `scheduler`, `auth`, `web`) go to `system_logs`, next to the gateway's and nodes' rows (B12). Writes on a separate
 * connection, so an error logged inside a transaction that rolls back is kept. Never throws: logging must not break
 * the request (a failure is dropped silently, which also prevents recursion).
 */
final class SystemLogHandler extends AbstractProcessingHandler
{
    public const array SOURCES = ['app', 'queue', 'scheduler', 'auth', 'web'];

    /** Same names as the gateway (docs/16 B12). */
    public const array LEVELS = ['DEBUG', 'INFO', 'NOTICE', 'WARN', 'ERROR'];

    private static bool $writing = false;

    protected function write(LogRecord $record): void
    {
        if (self::$writing) {
            return;
        }
        self::$writing = true;

        try {
            $context = $record->context;
            $source = is_string($context['source'] ?? null) && in_array($context['source'], self::SOURCES, true)
                ? $context['source'] : self::processSource();
            unset($context['source']);
            $level = self::level($record->level);
            $db = self::connection();
            $db->table('system_logs')->insert([
                'logged_at' => $record->datetime->setTimezone(new \DateTimeZone('UTC'))->format($db->getDriverName() === 'pgsql' ? 'Y-m-d\TH:i:s.u\Z' : 'Y-m-d H:i:s.u'),
                'source' => $source,
                'node_id' => null,
                'level' => $level,
                'target' => mb_substr($record->channel, 0, 60),
                'message' => mb_substr($record->message, 0, 8192),
                'fields' => $context === [] ? null : json_encode(self::fields($context), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR),
            ]);
            if ($db->getDriverName() === 'pgsql') {
                $db->select("SELECT pg_notify('magicdns_system_logs', ?)", [json_encode(['count' => 1, 'max_level' => $level])]);
            }
        } catch (Throwable) {
            // Table missing (before migrate), database down: the file channel of the stack still has the line.
        } finally {
            self::$writing = false;
        }
    }

    public static function level(Level $level): string
    {
        return match (true) {
            $level->value >= Level::Error->value => 'ERROR',
            $level === Level::Warning => 'WARN',
            $level === Level::Notice => 'NOTICE',
            $level === Level::Info => 'INFO',
            default => 'DEBUG',
        };
    }

    /**
     * Queue workers and the scheduler are told apart by the artisan command of the process.
     */
    private static function processSource(): string
    {
        if (! app()->runningInConsole()) {
            return 'app';
        }
        $command = (string) ($_SERVER['argv'][1] ?? '');

        return match (true) {
            str_starts_with($command, 'queue:'), str_starts_with($command, 'horizon') => 'queue',
            str_starts_with($command, 'schedule:') => 'scheduler',
            default => 'app',
        };
    }

    /**
     * A dedicated connection (same settings as the default one). Tests reuse the default connection: their rows stay
     * inside the test transaction (and an in-memory SQLite database cannot be shared anyway).
     */
    private static function connection(): Connection
    {
        $default = (string) config('database.default');
        if (app()->runningUnitTests()) {
            return DB::connection();
        }
        if (config('database.connections.system_logs') === null) {
            config(['database.connections.system_logs' => config("database.connections.{$default}")]);
        }

        return DB::connection('system_logs');
    }

    /**
     * @param  array<array-key, mixed>  $context
     * @return array<array-key, mixed>
     */
    private static function fields(array $context): array
    {
        return array_map(fn (mixed $value): mixed => match (true) {
            $value instanceof Throwable => ['class' => $value::class, 'message' => $value->getMessage(), 'at' => $value->getFile().':'.$value->getLine()],
            is_object($value) => method_exists($value, '__toString') ? (string) $value : $value::class,
            default => $value,
        }, $context);
    }
}
