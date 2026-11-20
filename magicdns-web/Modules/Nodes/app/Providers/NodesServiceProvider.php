<?php

namespace Modules\Nodes\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Modules\Core\Contracts\ExternalZoneDs;
use Modules\Core\Contracts\NodeSearch;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Jobs\ReconcileNodeStateJob;
use Modules\Nodes\Jobs\RenewTlsCertificatesJob;
use Modules\Nodes\Support\EloquentExternalZoneDs;
use Modules\Nodes\Support\EloquentNodeCommands;
use Modules\Nodes\Support\EloquentNodeSearch;
use Nwidart\Modules\Support\ModuleServiceProvider;

class NodesServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Nodes';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'nodes';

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

        $this->app->bind(NodeCommands::class, EloquentNodeCommands::class);
        $this->app->bind(NodeSearch::class, EloquentNodeSearch::class);
        $this->app->bind(ExternalZoneDs::class, EloquentExternalZoneDs::class);
    }

    public function boot(): void
    {
        parent::boot();

        // Registration is the only token-guessing surface: tight per route + IP. The rest is gateway traffic.
        RateLimiter::for('internal-register', fn (Request $request): Limit => Limit::perMinute(10)->by($request->path().'|'.$request->ip()));
        RateLimiter::for('internal', fn (Request $request): Limit => Limit::perMinute(1200)->by((string) $request->ip()));
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new ReconcileNodeStateJob)->everyMinute();
        // 30 s (docs/13 says every minute): a 60 s poll would race the 60 s heartbeat_lost/offline thresholds.
        $schedule->job(new PollDriverHealthJob)->everyThirtySeconds();
        $schedule->job(new RenewTlsCertificatesJob)->dailyAt('03:17');
    }
}
