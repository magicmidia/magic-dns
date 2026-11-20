<?php

namespace Modules\Nodes\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Modules\Nodes\Jobs\ReconcileNodeStateJob;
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

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new ReconcileNodeStateJob)->everyMinute();
    }
}
