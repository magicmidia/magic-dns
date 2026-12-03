<?php

namespace Modules\Nodes\Providers;

use App\Models\User;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Inertia\Inertia;
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Contracts\DigestSection;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Core\Contracts\ExternalZoneDs;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Contracts\SetupDnsServer;
use Modules\Filtering\Contracts\NodeFilterStatus;
use Modules\Filtering\Contracts\RpzConsumers;
use Modules\Nodes\Contracts\NodeCommands;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Jobs\PollDriverQueryLogsJob;
use Modules\Nodes\Jobs\ReconcileNodeStateJob;
use Modules\Nodes\Jobs\RenewTlsCertificatesJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Support\EloquentClusterScope;
use Modules\Nodes\Support\EloquentExternalZoneDs;
use Modules\Nodes\Support\EloquentNodeCommands;
use Modules\Nodes\Support\EloquentNodeFilterStatus;
use Modules\Nodes\Support\EloquentNodeSearch;
use Modules\Nodes\Support\EloquentRpzConsumers;
use Modules\Nodes\Support\ExpiringTlsCertificates;
use Modules\Nodes\Support\NodesDownDigest;
use Modules\Nodes\Support\SetupExternalNode;
use Modules\Zones\Contracts\NameserverWithdrawal;
use Modules\Zones\Support\ZoneNameserverWithdrawal;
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
        $this->app->bind(RpzConsumers::class, EloquentRpzConsumers::class);
        $this->app->bind(NodeFilterStatus::class, EloquentNodeFilterStatus::class);
        $this->app->bind(SetupDnsServer::class, SetupExternalNode::class);
        $this->app->tag([ExpiringTlsCertificates::class], ExpiringItems::TAG);
        $this->app->tag([NodesDownDigest::class], DigestSection::TAG);
        // shortcut: the Zones implementation is bound here so ZonesServiceProvider is not edited concurrently; move it there.
        $this->app->bindIf(NameserverWithdrawal::class, ZoneNameserverWithdrawal::class);
        $this->app->scoped(ClusterScope::class, EloquentClusterScope::class);
    }

    public function boot(): void
    {
        parent::boot();

        // Registration is the only token-guessing surface: tight per route + IP. The rest is gateway traffic.
        RateLimiter::for('internal-register', fn (Request $request): Limit => Limit::perMinute(10)->by($request->path().'|'.$request->ip()));
        RateLimiter::for('internal', fn (Request $request): Limit => Limit::perMinute(1200)->by((string) $request->ip()));

        // Global cluster filter of the shell (docs/16 C14): `?cluster=` wins over the saved preference.
        Inertia::share('clusterFilter', function (): ?array {
            $user = request()->user();
            if (! $user instanceof User) {
                return null;
            }
            $scope = app(ClusterScope::class);
            $requested = request()->query('cluster');

            return ['selected' => $scope->selected($user, is_string($requested) ? $requested : null), 'options' => $scope->options($user)];
        });
        Inertia::share('clusterHealth', function (): ?array {
            $user = request()->user();
            if (! $user instanceof User) {
                return null;
            }
            $scope = app(ClusterScope::class);
            $requested = request()->query('cluster');
            $cluster = $scope->selected($user, is_string($requested) ? $requested : null);
            $counts = Node::query()->visibleTo($user)->when($cluster !== null, fn ($q) => $q->where('cluster_id', $cluster))
                ->selectRaw("count(*) AS total, sum(CASE WHEN status = 'online' THEN 1 ELSE 0 END) AS online")->first();

            return ['online' => (int) $counts?->getAttribute('online'), 'total' => (int) $counts?->getAttribute('total')];
        });
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new ReconcileNodeStateJob)->everyMinute();
        // 30 s (docs/13 says every minute): a 60 s poll would race the 60 s heartbeat_lost/offline thresholds.
        $schedule->job(new PollDriverHealthJob)->everyThirtySeconds();
        $schedule->job(new PollDriverQueryLogsJob)->everyMinute();
        $schedule->job(new MonitorNodesJob)->everyMinute();
        $schedule->job(new RenewTlsCertificatesJob)->dailyAt('03:17');
        // 30-day availability needs 30 days of 5-minute samples (docs/16 C11): keep 35.
        $schedule->call(fn () => DB::table('node_health_samples')->where('bucket', '<', now()->subDays(35))->delete())
            ->name('prune-node-health-samples')->dailyAt('03:47');
    }
}
