<?php

namespace Modules\Core\Providers;

use App\Models\User;
use Dedoc\Scramble\Configuration\ParametersExtractors;
use Dedoc\Scramble\Scramble;
use Dedoc\Scramble\Support\Generator\Operation;
use Dedoc\Scramble\Support\RouteInfo;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Laravel\Sanctum\Sanctum;
use Modules\Core\Console\AuditPruneCommand;
use Modules\Core\Console\AuditVerifyCommand;
use Modules\Core\Console\CreateUserCommand;
use Modules\Core\Console\E2eSeedCommand;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Core\Enums\Permission;
use Modules\Core\Models\PersonalAccessToken;
use Modules\Core\Support\DatabaseZoneSearch;
use Modules\Core\Support\LaravelDataParametersExtractor;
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
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->command('magicdns:audit:prune')->dailyAt('03:30');
    }
}
