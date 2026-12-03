<?php

namespace Modules\Telemetry\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\Facades\Event;
use Inertia\Inertia;
use Modules\Core\Contracts\BackupRestore;
use Modules\Core\Contracts\DigestSection;
use Modules\Core\Contracts\OutboundDestinations;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Console\LiveTailCommand;
use Modules\Telemetry\Console\RestoreBackupCommand;
use Modules\Telemetry\Console\TimescaleInstallCommand;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Http\Middleware\GuardIntegrationZoneDeletion;
use Modules\Telemetry\Http\Middleware\RecordWebRequest;
use Modules\Telemetry\Jobs\AggregateQueryStatsJob;
use Modules\Telemetry\Jobs\ExportLogsJob;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;
use Modules\Telemetry\Jobs\RunBackupJob;
use Modules\Telemetry\Jobs\RunDetectorsJob;
use Modules\Telemetry\Jobs\SyncZabbixJob;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Repositories\SqlQueryLogRepository;
use Modules\Telemetry\Repositories\TimescaleQueryLogRepository;
use Modules\Telemetry\States\Open;
use Modules\Telemetry\Support\Backup\ArchiveRestore;
use Modules\Telemetry\Support\CoreOutboundDestinations;
use Modules\Telemetry\Support\IncidentsAndTrafficDigest;
use Modules\Zones\Contracts\PublicZoneDirectory;
use Modules\Zones\Contracts\ZoneDeletion;
use Modules\Zones\Contracts\ZoneExport;
use Modules\Zones\Support\BindZoneExport;
use Modules\Zones\Support\DatabasePublicZoneDirectory;
use Modules\Zones\Support\EloquentZoneDeletion;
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
        TimescaleInstallCommand::class,
        RestoreBackupCommand::class,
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

        // docs/11 §9, docs/16 C9: the Control Plane database (any driver) or TimescaleDB, without touching Web/API.
        $this->app->singleton(QueryLogRepository::class, fn () => config('telemetry.query_log.store') === 'timescale'
            ? new TimescaleQueryLogRepository
            : new SqlQueryLogRepository);
        // shortcut: the Zones implementation is bound here so ZonesServiceProvider is not edited concurrently; move it there.
        $this->app->bindIf(ZoneExport::class, BindZoneExport::class);
        $this->app->bindIf(ZoneDeletion::class, EloquentZoneDeletion::class);
        $this->app->bindIf(PublicZoneDirectory::class, DatabasePublicZoneDirectory::class);
        $this->app->bind(OutboundDestinations::class, CoreOutboundDestinations::class);
        $this->app->bind(BackupRestore::class, ArchiveRestore::class);
        $this->app->tag([IncidentsAndTrafficDigest::class], DigestSection::TAG);
    }

    public function boot(): void
    {
        parent::boot();

        // Source `web` of the system logs (docs/16 C24).
        $this->app['router']->pushMiddlewareToGroup('web', RecordWebRequest::class);
        // "Block zone deletion" of the Terraform/Ansible integrations (docs/16 C29).
        $this->app['router']->pushMiddlewareToGroup('api', GuardIntegrationZoneDeletion::class);
        $this->app['router']->pushMiddlewareToGroup('api', RecordWebRequest::class);

        // Sidebar badge + top bar bell (AppLayout): open (not acknowledged) incidents. Shared per request: Octane
        // flushes Inertia's shared props after each request, so a one-off share at boot would vanish after the first.
        Event::listen(RouteMatched::class, function (): void {
            Inertia::share('openIncidents', fn () => request()->user()?->can(Permission::TelemetryView->value)
                ? Incident::query()->whereState('status', Open::class)->count()
                : null);
        });
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new MaintainQueryLogPartitionsJob)->dailyAt('00:05');
        $schedule->job(new RunDetectorsJob)->everyMinute();
        $schedule->job(new AggregateQueryStatsJob)->everyFiveMinutes();
        $schedule->job(new ExportLogsJob)->everyMinute();
        $schedule->job(new SyncZabbixJob)->everyMinute()->when(fn (): bool => SyncZabbixJob::enabled());
        $schedule->job(new RunBackupJob)->cron(RunBackupJob::cron())->name('magicdns-backup')->when(fn (): bool => RunBackupJob::scheduled());
    }
}
