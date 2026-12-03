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
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\Response;
use Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider;
use Laravel\Fortify\Fortify;
use Laravel\Fortify\RecoveryCode;
use Modules\Core\Contracts\BackupRestore;
use Modules\Core\Contracts\SetupDnsServer;
use Modules\Core\Database\Seeders\CoreDatabaseSeeder;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\PasswordPolicy;
use Modules\Core\Support\Setup\EnvWriter;
use Modules\Core\Support\Setup\Requirements;
use Modules\Core\Support\Setup\TelemetryPayload;
use Modules\Core\Support\UpdateCheck;
use PDO;
use Spatie\LaravelSettings\Settings;
use Throwable;

/**
 * Setup wizard (docs/16 C20, M-SETUP; database step per §8.1/§8.2): open only while GeneralSettings.installed is
 * false (route middleware `setup.open`), reopened by `php artisan magicdns:setup --force`.
 */
final class SetupController
{
    /** Features turned off outside PostgreSQL (docs/16 §8.2), listed when MySQL or SQLite is chosen. */
    private const string HOSTNAME = '/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}\\.?$/i';

    public const array PGSQL_ONLY = ['timescaledb', 'native_partitioning', 'listen_notify', 'gateway_role_grants'];

    public function show(Request $request, GeneralSettings $general, SecuritySettings $security): Response
    {
        $checks = Requirements::check($request);
        $connection = (array) config('database.connections.'.config('database.default'));
        $zoneDefaults = self::zoneDefaults()?->toArray() ?? [];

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
                'check_updates' => $general->check_updates,
                // No MAGICDNS_UPDATE_URL: the switch is hidden and nothing is ever requested.
                'check_updates_available' => UpdateCheck::url() !== '',
                'ns' => $zoneDefaults['default_ns']['external'] ?? [],
                'soa_contact' => $zoneDefaults['soa_admin_email'] ?? '',
            ],
            'dnsDrivers' => app()->bound(SetupDnsServer::class) ? app(SetupDnsServer::class)->drivers() : [],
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

    /**
     * "Servidor DNS" step, external driver: connection test and the zones an import would bring.
     */
    public function testDriver(Request $request): JsonResponse
    {
        abort_unless(app()->bound(SetupDnsServer::class), 404);

        return response()->json(app(SetupDnsServer::class)->test($request->all()));
    }

    /**
     * "Administrador" step: new TOTP secret, QR code and recovery codes, kept in the session until the installation
     * saves them on the administrator (only after the code is confirmed).
     */
    public function twoFactor(Request $request, TwoFactorAuthenticationProvider $provider): JsonResponse
    {
        $email = $request->validate(['email' => ['required', 'email', 'max:255']])['email'];
        $secret = $provider->generateSecretKey();
        $codes = array_map(fn (): string => RecoveryCode::generate(), range(1, 8));

        $request->session()->put('setup.two_factor', ['secret' => Fortify::currentEncrypter()->encrypt($secret), 'recovery_codes' => $codes, 'confirmed' => false]);

        // Transient user: only for Fortify's QR rendering (label = e-mail), never saved.
        $user = (new User)->forceFill(['email' => $email, 'two_factor_secret' => Fortify::currentEncrypter()->encrypt($secret)]);

        return response()->json(['svg' => $user->twoFactorQrCodeSvg(), 'secret' => $secret, 'recovery_codes' => $codes]);
    }

    public function confirmTwoFactor(Request $request, TwoFactorAuthenticationProvider $provider): JsonResponse
    {
        $code = $request->validate(['code' => ['required', 'string', 'max:16']])['code'];
        /** @var array{secret: string, recovery_codes: list<string>, confirmed: bool}|null $enrollment */
        $enrollment = $request->session()->get('setup.two_factor');

        if ($enrollment === null || ! $provider->verify(Fortify::currentEncrypter()->decrypt($enrollment['secret']), $code)) {
            throw ValidationException::withMessages(['code' => __('The provided two factor authentication code was invalid.')]);
        }
        $request->session()->put('setup.two_factor.confirmed', true);

        return response()->json(['confirmed' => true]);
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
            // "restore" has its own endpoint (restore()): the archive brings the admin and settings.
            'mode' => ['required', Rule::in(['new', 'migrate'])],
            'instance.organization_name' => ['required', 'string', 'max:120'],
            'instance.public_url' => ['required', 'url:http,https', 'max:255'],
            'instance.environment' => ['required', Rule::in(['production', 'staging', 'development'])],
            'instance.timezone' => ['required', 'timezone:all'],
            'instance.locale' => ['required', Rule::in(['pt_BR', 'en'])],
            'instance.default_theme' => ['required', Rule::in(['light', 'dark', 'system'])],
            'instance.force_https' => ['required', 'boolean'],
            'instance.telemetry_enabled' => ['required', 'boolean'],
            'instance.check_updates' => [Rule::excludeIf(UpdateCheck::url() === ''), 'sometimes', 'boolean'],
            'mail' => ['nullable', 'array'],
            ...collect(self::mailRules())->mapWithKeys(fn ($rules, $key) => ["mail.{$key}" => ['exclude_without:mail', ...$rules]])->all(),
            'admin.name' => ['required', 'string', 'max:255'],
            'admin.email' => ['required', 'email', 'max:255', Rule::unique('users', 'email')],
            'admin.password' => ['required', 'string', 'confirmed', ...PasswordPolicy::rules(null)],
            'admin.require_two_factor' => ['required', 'boolean'],
            'admin.emergency_access' => ['required', 'boolean'],
            'server.kind' => ['required', Rule::in(['node', 'driver', 'later'])],
            'server.driver' => ['exclude_unless:server.kind,driver', 'required', 'array'],
            'server.import' => ['sometimes', 'boolean'],
            'dns.default_ttl' => ['required', 'integer', 'between:0,2147483647'],
            'dns.ns' => ['sometimes', 'array', 'max:13'],
            'dns.ns.*' => ['string', 'max:253', 'regex:'.self::HOSTNAME],
            'dns.soa_contact' => ['nullable', 'email', 'max:255'],
        ]);

        /** @var array{secret: string, recovery_codes: list<string>, confirmed: bool}|null $enrollment */
        $enrollment = $request->session()->get('setup.two_factor');
        $enrolled = $enrollment !== null && $enrollment['confirmed'];
        if ($data['admin']['require_two_factor'] && ! $enrolled) {
            throw ValidationException::withMessages(['admin.two_factor' => __('Confirm the authenticator app code first.')]);
        }

        $tasks = [];
        $tasks[] = ['key' => 'migrations', 'status' => self::migrate() ? 'done' : 'failed'];

        $general->fill([
            ...$data['instance'],
            'default_ttl' => (int) $data['dns']['default_ttl'],
        ])->save();
        $env = ['APP_URL' => rtrim((string) $data['instance']['public_url'], '/'), ...self::mailEnv($data['mail'] ?? null)];
        $written = EnvWriter::write($env);
        config(['app.url' => $env['APP_URL']]); // links built below (node install command) use the new address
        $zoneDefaults = self::zoneDefaults();
        if ($zoneDefaults !== null) {
            $ns = array_map(fn (string $name): string => rtrim(strtolower($name), '.').'.', $data['dns']['ns'] ?? []);
            $zoneDefaults->fill([
                'soa_admin_email' => (string) ($data['dns']['soa_contact'] ?? ''),
                // One list in the wizard: the default NS of every zone class (Settings › Zonas splits them later).
                'default_ns' => ['external' => $ns, 'internal' => $ns, 'reverse' => $ns],
            ])->save();
        }
        $tasks[] = ['key' => 'settings', 'status' => 'done'];
        $tasks[] = ['key' => 'environment', 'status' => $written ? 'done' : 'manual', 'lines' => $written ? [] : EnvWriter::lines(self::maskSecrets($env))];

        (new CoreDatabaseSeeder)->run();
        $tasks[] = ['key' => 'roles', 'status' => 'done'];

        $admin = new User;
        $admin->forceFill([
            'name' => $data['admin']['name'], 'email' => $data['admin']['email'], 'password' => $data['admin']['password'],
            'require_two_factor' => (bool) $data['admin']['require_two_factor'], 'emergency_access' => (bool) $data['admin']['emergency_access'],
            ...($enrolled ? [
                'two_factor_secret' => $enrollment['secret'],
                'two_factor_recovery_codes' => Fortify::currentEncrypter()->encrypt((string) json_encode($enrollment['recovery_codes'])),
                'two_factor_confirmed_at' => now(),
            ] : []),
        ])->save();
        $admin->assignRole(Role::Admin->value);
        $request->session()->forget('setup.two_factor');
        $tasks[] = ['key' => 'admin', 'status' => 'done'];

        if ($data['server']['kind'] === 'driver' && app()->bound(SetupDnsServer::class)) {
            try {
                $tasks[] = ['key' => 'driver', ...app(SetupDnsServer::class)->create($data['server']['driver'], $admin, (bool) ($data['server']['import'] ?? false))];
            } catch (ValidationException $e) {
                // The wizard tested the connection already; a late failure leaves the node for the Drivers screen.
                $tasks[] = ['key' => 'driver', 'status' => 'failed', 'imported' => 0, 'error' => (string) collect($e->errors())->flatten()->first()];
            }
        }
        $nodeRegistration = $data['server']['kind'] === 'node' && app()->bound(SetupDnsServer::class);
        if ($nodeRegistration) {
            $tasks[] = ['key' => 'node', 'status' => 'done', ...app(SetupDnsServer::class)->registerNode($admin)];
        }

        $general->installed = true;
        $general->save();
        $tasks[] = ['key' => 'finish', 'status' => 'done'];

        Auth::guard('web')->login($admin);
        $request->session()->regenerate();

        return response()->json([
            'tasks' => $tasks,
            'next' => match (true) {
                $data['mode'] === 'migrate' => url('/zones'),
                // Topology shows the node once it registers; its dialog issues a new token if this one expired.
                $data['server']['kind'] === 'node' => url($nodeRegistration ? '/topology' : '/topology?register=1'),
                $data['server']['kind'] === 'driver' => url('/drivers'),
                default => url('/'),
            },
        ]);
    }

    /**
     * "Restaurar backup" mode: restores an uploaded archive on the database chosen in the database step. The archive
     * brings users, roles and settings, so the wizard ends at the login with the restored accounts.
     */
    public function restore(Request $request, GeneralSettings $general): JsonResponse
    {
        abort_unless(app()->bound(BackupRestore::class), 404);
        if (Requirements::blocking(Requirements::check($request))) {
            throw ValidationException::withMessages(['requirements' => __('Fix the failed requirements first.')]);
        }
        $data = $request->validate([
            'file' => ['required', 'file', 'extensions:zip', 'max:2097152'], // 2 GB; PHP's upload limits apply first
            'password' => ['nullable', 'string', 'max:255'],
            'confirm' => ['accepted'],
        ]);

        $dir = storage_path('app/backup-restore');
        $path = $data['file']->move($dir, Str::ulid().'.zip')->getPathname();
        try {
            $outcome = app(BackupRestore::class)->restore($path, $data['password'] ?? null);
        } finally {
            File::delete($path);
        }
        if (! $outcome['ok']) {
            throw ValidationException::withMessages(['file' => (string) $outcome['error']]);
        }

        // The restored settings say "installed" already; saved again in case the archive predates the flag.
        $general->refresh();
        $general->installed = true;
        $general->save();

        return response()->json(['tasks' => [['key' => 'restore', 'status' => 'done', 'zones' => $outcome['zones'], 'records' => $outcome['records']]], 'next' => url('/login')]);
    }

    /**
     * Zones' defaults (group `zone_defaults`), found through the settings registry: Core does not import Zones.
     */
    private static function zoneDefaults(): ?Settings
    {
        foreach ((array) config('settings.settings') as $class) {
            if (is_string($class) && is_subclass_of($class, Settings::class) && $class::group() === 'zone_defaults') {
                return app($class);
            }
        }

        return null;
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
