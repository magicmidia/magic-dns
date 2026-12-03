<?php

namespace Modules\Drivers\Providers;

use Modules\Core\Contracts\AxfrClient;
use Modules\Drivers\Engines\Unbound\UnboundControl;
use Modules\Drivers\Engines\Unbound\UnboundTlsControl;
use Modules\Drivers\Support\DriverManager;
use Modules\Drivers\Support\TsigAxfrClient;
use Nwidart\Modules\Support\ModuleServiceProvider;

/**
 * Library module (docs/13 §1): contracts, DTOs, DriverManager and engines. Nodes owns nodes/node_zone_sync and runs
 * the jobs that call the drivers.
 */
class DriversServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Drivers';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'drivers';

    public function register(): void
    {
        parent::register();

        $this->app->singleton(DriverManager::class);
        $this->app->bind(UnboundControl::class, UnboundTlsControl::class);
        $this->app->bind(AxfrClient::class, TsigAxfrClient::class);
    }
}
