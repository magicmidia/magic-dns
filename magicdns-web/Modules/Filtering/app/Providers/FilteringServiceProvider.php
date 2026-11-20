<?php

namespace Modules\Filtering\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Modules\Filtering\Actions\CompileFilterBundleAction;
use Modules\Filtering\Contracts\FilterBundles;
use Modules\Filtering\Jobs\RefreshDueBlocklistsJob;
use Modules\Filtering\Support\EloquentFilterBundles;
use Nwidart\Modules\Support\ModuleServiceProvider;

class FilteringServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Filtering';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'filtering';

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

        $this->app->bind(FilterBundles::class, EloquentFilterBundles::class);
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new RefreshDueBlocklistsJob)->everyFiveMinutes();

        // Schedules are compiled to UTC for the current week: recompiling picks up DST changes.
        // No new revision when the bundle did not change (CompileFilterBundleAction).
        $schedule->call(fn () => app(CompileFilterBundleAction::class)->handle())->hourly()->name('filtering:compile-bundle');
    }
}
