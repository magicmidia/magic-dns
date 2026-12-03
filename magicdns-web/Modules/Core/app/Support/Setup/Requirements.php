<?php

declare(strict_types=1);

namespace Modules\Core\Support\Setup;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use Symfony\Component\Process\ExecutableFinder;
use Throwable;

/**
 * "Requisitos" step of the setup wizard (docs/16 C20): each check is ok | warn | err with a suggested fix; any
 * `err` blocks the installation.
 *
 * @phpstan-type Check array{key: string, status: 'ok'|'warn'|'err', detail: string, fix: string|null}
 */
final class Requirements
{
    public const string SCHEDULER_HEARTBEAT = 'magicdns:scheduler:heartbeat';

    private const array EXTENSIONS = ['ctype', 'curl', 'dom', 'fileinfo', 'filter', 'mbstring', 'openssl', 'pdo', 'sodium', 'tokenizer', 'xml', 'zip'];

    /**
     * @return list<Check>
     */
    public static function check(Request $request): array
    {
        $missing = array_values(array_filter(self::EXTENSIONS, fn (string $ext): bool => ! extension_loaded($ext)));
        $pdo = 'pdo_'.(DB::connection()->getDriverName());

        return [
            self::make('php', version_compare(PHP_VERSION, '8.4.0', '>=') ? 'ok' : 'err', PHP_VERSION, 'PHP >= 8.4'),
            self::make('extensions', $missing === [] && extension_loaded($pdo) ? 'ok' : 'err',
                $missing === [] ? implode(', ', [...self::EXTENSIONS, $pdo]) : implode(', ', $missing),
                'Install the missing PHP extensions'),
            self::make('vendor', is_file(base_path('vendor/autoload.php')) ? 'ok' : 'err', 'vendor/', 'composer install --no-dev'),
            self::make('assets', is_file(public_path('build/manifest.json')) ? 'ok' : 'err', 'public/build', 'npm ci && npm run build'),
            self::make('storage', is_writable(storage_path()) && is_writable(base_path('bootstrap/cache')) ? 'ok' : 'err',
                'storage/, bootstrap/cache/', 'Give the web server user write access'),
            self::redis(),
            self::make('scheduler', Cache::has(self::SCHEDULER_HEARTBEAT) ? 'ok' : 'warn', 'schedule:work',
                'Run `php artisan schedule:work` (or the scheduler role of the image)'),
            self::make('dig', (new ExecutableFinder)->find('dig') !== null ? 'ok' : 'warn', 'dig', 'Install bind9-dnsutils / bind-utils'),
            self::make('https', $request->isSecure() ? 'ok' : 'warn', $request->getScheme(), 'Serve the panel over HTTPS (TLS at the proxy + TRUSTED_PROXIES)'),
            self::clock(),
            self::reachable('nats', (string) config('services.nats.url'), 4222, 'Start NATS and check NATS_URL'),
            self::reachable('gateway', (string) config('nodes.gateway_address', ''), 50051, 'Start magic-dns-gateway and check MAGICDNS_GATEWAY_ADDRESS'),
        ];
    }

    /**
     * @param  list<Check>  $checks
     */
    public static function blocking(array $checks): bool
    {
        return in_array('err', array_column($checks, 'status'), true);
    }

    /**
     * @param  'ok'|'warn'|'err'  $status
     * @return Check
     */
    private static function make(string $key, string $status, string $detail, ?string $fix): array
    {
        return ['key' => $key, 'status' => $status, 'detail' => $detail, 'fix' => $status === 'ok' ? null : $fix];
    }

    /**
     * @return Check
     */
    private static function redis(): array
    {
        try {
            Redis::connection()->ping();

            return self::make('redis', 'ok', 'Redis', null);
        } catch (Throwable) {
            return self::make('redis', 'err', 'Redis', 'Start Redis and check REDIS_HOST/REDIS_PORT');
        }
    }

    /**
     * PHP clock against the database clock (DNSSEC signatures and TOTP depend on it).
     *
     * @return Check
     */
    private static function clock(): array
    {
        try {
            $db = match (DB::connection()->getDriverName()) {
                'sqlite' => (string) DB::scalar("SELECT strftime('%s','now')"),
                'mysql', 'mariadb' => (string) DB::scalar('SELECT UNIX_TIMESTAMP()'),
                default => (string) DB::scalar('SELECT EXTRACT(EPOCH FROM now())'),
            };
            $skew = abs(time() - (int) $db);
        } catch (Throwable) {
            return self::make('clock', 'warn', '?', 'Synchronize the clock (NTP)');
        }

        return self::make('clock', $skew <= 5 ? 'ok' : 'warn', $skew.' s', 'Synchronize the clock (NTP)');
    }

    /**
     * @return Check
     */
    private static function reachable(string $key, string $address, int $defaultPort, string $fix): array
    {
        $parts = parse_url(str_contains($address, '://') ? $address : 'tcp://'.$address);
        $host = $parts['host'] ?? '';
        if ($host === '') {
            return self::make($key, 'warn', '—', $fix);
        }
        $port = $parts['port'] ?? $defaultPort;
        $socket = @fsockopen($host, $port, $errno, $errstr, 1.0);
        if ($socket !== false) {
            fclose($socket);
        }

        return self::make($key, $socket !== false ? 'ok' : 'warn', "{$host}:{$port}", $fix);
    }
}
