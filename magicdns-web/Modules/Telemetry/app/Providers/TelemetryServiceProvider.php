<?php

namespace Modules\Telemetry\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Inertia\Inertia;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Console\LiveTailCommand;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;
use Modules\Telemetry\Jobs\RunDetectorsJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Repositories\PostgresQueryLogRepository;
use Modules\Telemetry\States\Open;
use Nwidart\Modules\Support\ModuleServiceProvider;

class TelemetryServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Telemetry';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'telemetry';

    /**
     * Command classes to register.
     *
     * @var string[]
     */
    protected array $commands = [
        LiveTailCommand::class,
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

        // docs/11 §9: swap for ClickHouse/Timescale without touching Web/API.
        $this->app->singleton(QueryLogRepository::class, PostgresQueryLogRepository::class);
    }

    public function boot(): void
    {
        parent::boot();

        // Sidebar badge + top bar bell (AppLayout): open (not acknowledged) incidents.
        Inertia::share('openIncidents', fn () => request()->user()?->can(Permission::TelemetryView->value)
            ? Incident::query()->whereState('status', Open::class)->count()
            : null);
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new MaintainQueryLogPartitionsJob)->dailyAt('00:05');
        $schedule->job(new RunDetectorsJob)->everyMinute();
    }
}
