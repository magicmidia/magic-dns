<?php

namespace Modules\Zones\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Zones\Console\BenchStormCommand;
use Modules\Zones\Contracts\ChallengeRecords;
use Modules\Zones\Contracts\TsigKeyring;
use Modules\Zones\Contracts\ZoneImport;
use Modules\Zones\Contracts\ZoneTransferPeers;
use Modules\Zones\Jobs\MaintainDnssecJob;
use Modules\Zones\Support\OwnedTsigKeys;
use Modules\Zones\Support\ZoneChallengeRecords;
use Modules\Zones\Support\ZoneImporter;
use Modules\Zones\Support\ZoneNameSearch;
use Modules\Zones\Support\ZoneTransferGrants;
use Nwidart\Modules\Support\ModuleServiceProvider;

class ZonesServiceProvider extends ModuleServiceProvider
{
    /**
     * The name of the module.
     */
    protected string $name = 'Zones';

    /**
     * The lowercase version of the module name.
     */
    protected string $nameLower = 'zones';

    /**
     * Command classes to register.
     *
     * @var string[]
     */
    protected array $commands = [
        BenchStormCommand::class,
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

        $this->app->bind(ChallengeRecords::class, ZoneChallengeRecords::class);
        $this->app->bind(ZoneImport::class, ZoneImporter::class);
        $this->app->bind(ZoneTransferPeers::class, ZoneTransferGrants::class);
        $this->app->bind(TsigKeyring::class, OwnedTsigKeys::class);
        // Replaces Core's DatabaseZoneSearch fallback (bound with bindIf).
        $this->app->bind(ZoneSearch::class, ZoneNameSearch::class);
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new MaintainDnssecJob)->hourly();
    }
}
