<?php

namespace Modules\Core\Providers;

use App\Models\User;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Laravel\Sanctum\Sanctum;
use Modules\Core\Console\CreateUserCommand;
use Modules\Core\Enums\Permission;
use Modules\Core\Models\PersonalAccessToken;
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

        // Coarse "granted by some team" fallback, reached only when spatie's Gate::before found no global permission.
        // With a model argument it refuses: resource checks belong to the policies (ZonePolicy, NodePolicy, ClusterPolicy).
        foreach (Permission::scoped() as $permission) {
            Gate::define($permission->value, fn (User $user, mixed ...$arguments): bool => $arguments === []
                && in_array($permission->value, TeamAccess::teamPermissions($user), true));
        }
    }

    /**
     * Define module schedules.
     *
     * @param  $schedule
     */
    // protected function configureSchedules(Schedule $schedule): void
    // {
    //     $schedule->command('inspire')->hourly();
    // }
}
