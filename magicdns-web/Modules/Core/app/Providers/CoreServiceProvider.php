<?php

namespace Modules\Core\Providers;

use App\Http\Middleware\EnforcePanelAccess;
use App\Models\User;
use Dedoc\Scramble\Configuration\ParametersExtractors;
use Dedoc\Scramble\Scramble;
use Dedoc\Scramble\Support\Generator\Operation;
use Dedoc\Scramble\Support\RouteInfo;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\URL;
use Illuminate\Validation\Rules\Password;
use Laravel\Sanctum\Sanctum;
use Modules\Core\Console\AuditPruneCommand;
use Modules\Core\Console\AuditVerifyCommand;
use Modules\Core\Console\CreateUserCommand;
use Modules\Core\Console\E2eSeedCommand;
use Modules\Core\Console\GeoIpUpdateCommand;
use Modules\Core\Console\NotifyExpiringCommand;
use Modules\Core\Console\SendWeeklyDigestCommand;
use Modules\Core\Console\SetupCommand;
use Modules\Core\Console\TelemetrySendCommand;
use Modules\Core\Console\UpdateCheckCommand;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Core\Settings\GeneralSettings;
use Modules\Core\Settings\SecuritySettings;
use Modules\Core\Support\DatabaseZoneSearch;
use Modules\Core\Support\LaravelDataParametersExtractor;
use Modules\Core\Support\PasswordPolicy;
use Modules\Core\Support\Setup\Requirements;
use Modules\Core\Support\TeamAccess;
use Nwidart\Modules\Support\ModuleServiceProvider;

class CoreServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Core';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'core';

    /**
     * Command classes to register.
     *
     * @var string[]
     */
    protected array $commands = [
        CreateUserCommand::class,
        AuditVerifyCommand::class,
        AuditPruneCommand::class,
        SetupCommand::class,
        GeoIpUpdateCommand::class,
        TelemetrySendCommand::class,
        UpdateCheckCommand::class,
        NotifyExpiringCommand::class,
        SendWeeklyDigestCommand::class,
        E2eSeedCommand::class,
    ];

    /**
     * Provider classes to register.
     *
     * @var string[]
     */
    protected array $providers = [
        EventServiceProvider::class,
        RouteServiceProvider::class,
    ];

    public function register(): void
    {
        parent::register();

        // The Zones module may bind its own implementation (bind replaces this fallback).
        $this->app->bindIf(ZoneSearch::class, DatabaseZoneSearch::class);
    }

    public function boot(): void
    {
        parent::boot();

        Sanctum::usePersonalAccessTokenModel(PersonalAccessToken::class);
        // Tokens of suspended/expired accounts, of accounts without API access, or used from outside the authorized
        // networks by a network-restricted account are rejected with 401 (docs/16 C23, C27).
        Sanctum::authenticateAccessTokensUsing(function (PersonalAccessToken $token, bool $isValid): bool {
            $owner = $token->tokenable;

            return $isValid && $owner instanceof User && $owner->canAccess() && $owner->allow_api_tokens
                && (! $owner->restrict_to_networks || EnforcePanelAccess::networkAllowed(request(), app(SecuritySettings::class)));
        });

        // Password policy of SecuritySettings for every Password::default() (docs/16 C23).
        Password::defaults(fn (): Password => PasswordPolicy::rule());

        // Public API v1 (docs/08): 600 req/min per token; runs after auth:sanctum so the token is known.
        RateLimiter::for('api-v1', function (Request $request): Limit {
            $token = $request->user()?->currentAccessToken();

            return Limit::perMinute(600)->by($token instanceof PersonalAccessToken ? 'token:'.$token->getKey() : 'ip:'.$request->ip());
        });

        // Secret-minting writes (API tokens, node registration tokens, TLS issuance): per user.
        RateLimiter::for('sensitive', fn (Request $request): Limit => Limit::perMinute(10)->by('user:'.($request->user()?->getAuthIdentifier() ?? $request->ip())));

        // OpenAPI (/docs/api): name the Sanctum abilities each operation needs (from its `abilities:` middleware).
        Scramble::configure()
            ->withParametersExtractors(fn (ParametersExtractors $extractors) => $extractors->append(LaravelDataParametersExtractor::class))
            ->withOperationTransformers(function (Operation $operation, RouteInfo $routeInfo): void {
                $abilities = collect($routeInfo->route->gatherMiddleware())
                    ->filter(fn (mixed $middleware): bool => is_string($middleware) && str_starts_with($middleware, 'abilities:'))
                    ->flatMap(fn (string $middleware): array => explode(',', substr($middleware, strlen('abilities:'))))
                    ->unique();

                if ($abilities->isNotEmpty()) {
                    $operation->description(trim($operation->description."\n\n".'Token abilities: `'.$abilities->implode('`, `').'`.'));
                }
            });

        // Coarse "granted by some team" fallback, reached only when spatie's Gate::before found no global permission.
        // With a model argument it refuses: resource checks belong to the policies (ZonePolicy, NodePolicy, ClusterPolicy).
        foreach (Permission::scoped() as $permission) {
            Gate::define($permission->value, fn (User $user, mixed ...$arguments): bool => $arguments === []
                && in_array($permission->value, TeamAccess::teamPermissions($user), true));
        }

        $this->applyGeneralSettings();
    }

    /**
     * Settings › Geral (docs/16 C23): the instance locale is the default of users without their own (the request
     * middleware applies theirs); the public URL is the base of absolute links built outside a request (queued
     * mails and notifications, scheduler) and of `config('app.url')` (install command, SSO metadata…).
     */
    private function applyGeneralSettings(): void
    {
        rescue(function (): void {
            $general = app(GeneralSettings::class);
            app()->setLocale($general->locale);
            $url = rtrim((string) $general->public_url, '/');
            if ($url !== '') {
                config(['app.url' => $url]);
                if ($this->app->runningInConsole()) {
                    URL::forceRootUrl($url);
                }
            }
        }, null, false); // Fresh install: settings not migrated yet.
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->command('magicdns:audit:prune')->dailyAt('03:30');
        $schedule->command('magicdns:geoip:update')->monthlyOn(3, '04:10');
        $schedule->command('magicdns:telemetry:send')->weeklyOn(1, '05:20');
        $schedule->command('magicdns:updates:check')->dailyAt('05:40');
        $schedule->command('magicdns:notify:expiring')->dailyAt('08:00');
        // Monday morning in the instance's timezone (Settings › Geral).
        $schedule->command('magicdns:notify:digest')->weeklyOn(1, '08:00')
            ->timezone((string) rescue(fn (): string => app(GeneralSettings::class)->timezone, config('app.timezone'), false));
        // Heartbeat read by the setup wizard's "scheduler" requirement (docs/16 C20).
        $schedule->call(fn () => Cache::put(Requirements::SCHEDULER_HEARTBEAT, now()->getTimestamp(), 180))->everyMinute()->name('scheduler-heartbeat');
    }
}
