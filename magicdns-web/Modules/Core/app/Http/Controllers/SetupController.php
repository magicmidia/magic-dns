<?php

declare(strict_types=1);

namespace Modules\Core\Http\Controllers;

use App\Models\User;
use DateTimeZone;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\PasswordPolicy;
use Modules\Core\Support\Setup\EnvWriter;
use Modules\Core\Support\Setup\Requirements;
use Modules\Core\Support\Setup\TelemetryPayload;
use PDO;
use Throwable;

/**
 * Setup wizard (docs/16 C20, M-SETUP; database step per §8.1/§8.2): open only while GeneralSettings.installed is
 * false (route middleware `setup.open`), reopened by `php artisan magicdns:setup --force`.
 */
final class SetupController
{
    /** Features turned off outside PostgreSQL (docs/16 §8.2), listed when MySQL or SQLite is chosen. */
    public const array PGSQL_ONLY = ['timescaledb', 'native_partitioning', 'listen_notify', 'gateway_role_grants'];

    public function show(Request $request, GeneralSettings $general, SecuritySettings $security): Response
    {
        $checks = Requirements::check($request);
        $connection = (array) config('database.connections.'.config('database.default'));

        return Inertia::render('Core::Setup', [
            'requirements' => $checks,
            'blocked' => Requirements::blocking($checks),
            'database' => [
                'current' => [
                    'driver' => DB::connection()->getDriverName(),
                    'host' => $connection['host'] ?? null,
                    'port' => $connection['port'] ?? null,
                    'database' => $connection['database'] ?? null,
                    'username' => $connection['username'] ?? null,
                    'pending_migrations' => self::pendingMigrations(),
                ],
                'drivers' => [
                    ['value' => 'pgsql', 'default' => true, 'min_version' => '16'],
                    ['value' => 'mysql', 'default' => false, 'min_version' => '8.0'],
                    ['value' => 'sqlite', 'default' => false, 'min_version' => '3.35'],
                ],
                'pgsql_only' => self::PGSQL_ONLY,
            ],
            'telemetry' => [
                'available' => (string) config('services.magicdns_telemetry.url') !== '',
                'payload' => TelemetryPayload::build(),
            ],
            'defaults' => [
                'organization_name' => $general->organization_name,
                'public_url' => $general->public_url ?? url('/'),
                'timezone' => $general->timezone,
                'locale' => $general->locale,
                'default_theme' => $general->default_theme,
                'default_ttl' => $general->default_ttl,
            ],
            'timezones' => DateTimeZone::listIdentifiers(),
            'passwordPolicy' => ['min_length' => $security->password_min_length, 'uncompromised' => $security->password_uncompromised],
            'modes' => ['new', 'restore', 'migrate'],
        ]);
    }

    /**
     * "Testar conexão": version, minimum version and, for the running connection, pending migrations.
     */
    public function testDatabase(Request $request): JsonResponse
    {
        $db = self::validateDatabase($request);

        return response()->json(self::probe($db));
    }

    /**
     * Saves the connection into `.env` (when writable) and, if it is the running one, applies pending migrations.
     */
    public function saveDatabase(Request $request): JsonResponse
    {
        $db = self::validateDatabase($request);
        $probe = self::probe($db);
        if (! $probe['ok'] || ! $probe['version_ok']) {
            throw ValidationException::withMessages(['driver' => $probe['error'] ?? __('Unsupported database version.')]);
        }

        $env = $db['driver'] === 'sqlite'
            ? ['DB_CONNECTION' => 'sqlite', 'DB_DATABASE' => $db['database']]
            : [
                'DB_CONNECTION' => $db['driver'], 'DB_HOST' => $db['host'], 'DB_PORT' => $db['port'],
                'DB_DATABASE' => $db['database'], 'DB_USERNAME' => $db['username'], 'DB_PASSWORD' => $db['password'] ?? '',
                ...($db['driver'] === 'pgsql' ? ['DB_SSLMODE' => $db['sslmode'] ?? 'prefer'] : []),
            ];
        $written = EnvWriter::write($env);
        $migrated = $probe['current'] && self::migrate();

        return response()->json([
            ...$probe,
            'env_written' => $written,
            // Shown when `.env` is read-only (containers): the operator sets them and restarts.
            'env_lines' => $written ? [] : EnvWriter::lines(self::maskSecrets($env)),
            'migrated' => $migrated,
            'restart_required' => ! $probe['current'],
        ]);
    }

    public function testMail(Request $request): JsonResponse
    {
        $mail = $request->validate([...self::mailRules(), 'to' => ['required', 'email']]);
        self::applyMail($mail);

        try {
            Mail::raw(__('MagicDNS test e-mail: delivery works.'), fn ($m) => $m->to($mail['to'])->subject('[MagicDNS] '.__('Test e-mail')));

            return response()->json(['ok' => true, 'error' => null]);
        } catch (Throwable $e) {
            return response()->json(['ok' => false, 'error' => class_basename($e).': '.mb_substr($e->getMessage(), 0, 300)]);
        }
    }

    /**
     * Review → run: executes the installation tasks in order and returns each one's result.
     */
    public function store(Request $request, GeneralSettings $general): JsonResponse
    {
        $checks = Requirements::check($request);
        if (Requirements::blocking($checks)) {
            throw ValidationException::withMessages(['requirements' => __('Fix the failed requirements first.')]);
        }

        $data = $request->validate([
            'mode' => ['required', Rule::in(['new', 'restore', 'migrate'])],
            'instance.organization_name' => ['required', 'string', 'max:120'],
            'instance.public_url' => ['required', 'url:http,https', 'max:255'],
            'instance.environment' => ['required', Rule::in(['production', 'staging', 'development'])],
            'instance.timezone' => ['required', 'timezone:all'],
            'instance.locale' => ['required', Rule::in(['pt_BR', 'en'])],
            'instance.default_theme' => ['required', Rule::in(['light', 'dark', 'system'])],
            'instance.force_https' => ['required', 'boolean'],
            'instance.telemetry_enabled' => ['required', 'boolean'],
            'mail' => ['nullable', 'array'],
            ...collect(self::mailRules())->mapWithKeys(fn ($rules, $key) => ["mail.{$key}" => ['exclude_without:mail', ...$rules]])->all(),
            'admin.name' => ['required', 'string', 'max:255'],
            'admin.email' => ['required', 'email', 'max:255', Rule::unique('users', 'email')],
            'admin.password' => ['required', 'string', 'confirmed', ...PasswordPolicy::rules(null)],
            'admin.require_two_factor' => ['required', 'boolean'],
            'admin.emergency_access' => ['required', 'boolean'],
            'server.kind' => ['required', Rule::in(['node', 'driver', 'later'])],
            'dns.default_ttl' => ['required', 'integer', 'between:0,2147483647'],
        ]);

        $tasks = [];
        $tasks[] = ['key' => 'migrations', 'status' => self::migrate() ? 'done' : 'failed'];

        $general->fill([
            ...$data['instance'],
            'default_ttl' => (int) $data['dns']['default_ttl'],
        ])->save();
        $env = ['APP_URL' => rtrim((string) $data['instance']['public_url'], '/'), ...self::mailEnv($data['mail'] ?? null)];
        $written = EnvWriter::write($env);
        $tasks[] = ['key' => 'settings', 'status' => 'done'];
        $tasks[] = ['key' => 'environment', 'status' => $written ? 'done' : 'manual', 'lines' => $written ? [] : EnvWriter::lines(self::maskSecrets($env))];

        (new CoreDatabaseSeeder)->run();
        $tasks[] = ['key' => 'roles', 'status' => 'done'];

        $admin = new User;
        $admin->forceFill([
            'name' => $data['admin']['name'], 'email' => $data['admin']['email'], 'password' => $data['admin']['password'],
            'require_two_factor' => (bool) $data['admin']['require_two_factor'], 'emergency_access' => (bool) $data['admin']['emergency_access'],
        ])->save();
        $admin->assignRole(Role::Admin->value);
        $tasks[] = ['key' => 'admin', 'status' => 'done'];

        $general->installed = true;
        $general->save();
        $tasks[] = ['key' => 'finish', 'status' => 'done'];

        Auth::guard('web')->login($admin);
        $request->session()->regenerate();

        return response()->json([
            'tasks' => $tasks,
            'next' => match (true) {
                $data['mode'] === 'restore' => url('/settings/backup'),
                $data['mode'] === 'migrate' => url('/zones'),
                $data['server']['kind'] === 'node' => url('/nodes'),
                $data['server']['kind'] === 'driver' => url('/drivers'),
                default => url('/'),
            },
        ]);
    }

    /**
     * @return array{driver: string, host: string|null, port: int|null, database: string, username: string|null, password: string|null, sslmode: string|null}
     */
    private static function validateDatabase(Request $request): array
    {
        $server = Rule::requiredIf(fn (): bool => $request->input('driver') !== 'sqlite');
        $data = $request->validate([
            'driver' => ['required', Rule::in(['pgsql', 'mysql', 'sqlite'])],
            'host' => [$server, 'nullable', 'string', 'max:255'],
            'port' => [$server, 'nullable', 'integer', 'between:1,65535'],
            'database' => ['required', 'string', 'max:255'],
            'username' => [$server, 'nullable', 'string', 'max:255'],
            'password' => ['nullable', 'string', 'max:255'],
            'sslmode' => ['nullable', Rule::in(['disable', 'prefer', 'require', 'verify-ca', 'verify-full'])],
        ]);

        return [
            'driver' => $data['driver'], 'host' => $data['host'] ?? null, 'port' => isset($data['port']) ? (int) $data['port'] : null,
            'database' => $data['database'], 'username' => $data['username'] ?? null, 'password' => $data['password'] ?? null,
            'sslmode' => $data['sslmode'] ?? null,
        ];
    }

    /**
     * @param  array{driver: string, host: string|null, port: int|null, database: string, username: string|null, password: string|null, sslmode: string|null}  $db
     * @return array{ok: bool, version: string|null, version_ok: bool, current: bool, pending_migrations: int|null, unavailable_features: list<string>, error: string|null}
     */
    private static function probe(array $db): array
    {
        $current = (array) config('database.connections.'.config('database.default'));
        $isCurrent = $db['driver'] === DB::connection()->getDriverName() && $db['database'] === ($current['database'] ?? null)
            && ($db['driver'] === 'sqlite' || ($db['host'] === ($current['host'] ?? null) && (string) $db['port'] === (string) ($current['port'] ?? '')));
        $features = $db['driver'] === 'pgsql' ? [] : self::PGSQL_ONLY;

        config(['database.connections.setup_probe' => [
            ...(array) config('database.connections.'.$db['driver']),
            ...array_filter($db, fn ($v) => $v !== null),
        ]]);
        DB::purge('setup_probe');

        try {
            $version = (string) DB::connection('setup_probe')->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION);
            $minimum = ['pgsql' => '16', 'mysql' => '8.0', 'sqlite' => '3.35'][$db['driver']];

            return [
                'ok' => true, 'version' => $version, 'version_ok' => version_compare($version, $minimum, '>='), 'current' => $isCurrent,
                'pending_migrations' => $isCurrent ? self::pendingMigrations() : null, 'unavailable_features' => $features, 'error' => null,
            ];
        } catch (Throwable $e) {
            // PDO messages carry host and user, never the password.
            return [
                'ok' => false, 'version' => null, 'version_ok' => false, 'current' => $isCurrent, 'pending_migrations' => null,
                'unavailable_features' => $features, 'error' => mb_substr($e->getMessage(), 0, 300),
            ];
        } finally {
            DB::purge('setup_probe');
        }
    }

    private static function pendingMigrations(): ?int
    {
        try {
            $migrator = app('migrator');
            if (! $migrator->repositoryExists()) {
                return null;
            }
            $files = $migrator->getMigrationFiles([database_path('migrations'), ...$migrator->paths()]);

            return count(array_diff(array_keys($files), $migrator->getRepository()->getRan()));
        } catch (Throwable) {
            return null;
        }
    }

    private static function migrate(): bool
    {
        try {
            return Artisan::call('migrate', ['--force' => true]) === 0;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * @return array<string, list<mixed>>
     */
    private static function mailRules(): array
    {
        return [
            'mailer' => ['required', Rule::in(['smtp', 'sendmail', 'log'])],
            'host' => ['required_if:mailer,smtp', 'nullable', 'string', 'max:255'],
            'port' => ['required_if:mailer,smtp', 'nullable', 'integer', 'between:1,65535'],
            'username' => ['nullable', 'string', 'max:255'],
            'password' => ['nullable', 'string', 'max:255'],
            'scheme' => ['nullable', Rule::in(['smtp', 'smtps'])],
            'from_address' => ['required', 'email', 'max:255'],
            'from_name' => ['nullable', 'string', 'max:100'],
        ];
    }

    /**
     * @param  array<string, mixed>  $mail
     */
    private static function applyMail(array $mail): void
    {
        config([
            'mail.default' => $mail['mailer'],
            'mail.mailers.smtp.host' => $mail['host'] ?? null,
            'mail.mailers.smtp.port' => $mail['port'] ?? null,
            'mail.mailers.smtp.username' => $mail['username'] ?? null,
            'mail.mailers.smtp.password' => $mail['password'] ?? null,
            'mail.mailers.smtp.scheme' => $mail['scheme'] ?? null,
            'mail.from.address' => $mail['from_address'],
            'mail.from.name' => $mail['from_name'] ?? 'MagicDNS',
        ]);
        Mail::purge();
    }

    /**
     * @param  array<string, mixed>|null  $mail
     * @return array<string, string|int|null>
     */
    private static function mailEnv(?array $mail): array
    {
        return $mail === null ? [] : [
            'MAIL_MAILER' => $mail['mailer'], 'MAIL_HOST' => $mail['host'] ?? null, 'MAIL_PORT' => $mail['port'] ?? null,
            'MAIL_USERNAME' => $mail['username'] ?? null, 'MAIL_PASSWORD' => $mail['password'] ?? null,
            'MAIL_SCHEME' => $mail['scheme'] ?? null, 'MAIL_FROM_ADDRESS' => $mail['from_address'],
            'MAIL_FROM_NAME' => $mail['from_name'] ?? 'MagicDNS',
        ];
    }

    /**
     * @param  array<string, string|int|null>  $env
     * @return array<string, string|int|null>
     */
    private static function maskSecrets(array $env): array
    {
        return array_merge($env, array_intersect_key(['MAIL_PASSWORD' => '********', 'DB_PASSWORD' => '********'], array_filter($env)));
    }
}
