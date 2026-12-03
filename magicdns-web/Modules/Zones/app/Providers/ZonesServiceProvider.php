<?php

namespace Modules\Zones\Providers;

use Illuminate\Console\Scheduling\Schedule;
use Modules\Core\Contracts\DigestSection;
use Modules\Core\Contracts\ExpiringItems;
use Modules\Core\Contracts\ZoneSearch;
use Modules\Zones\Console\BenchStormCommand;
use Modules\Zones\Contracts\AxfrZoneSource;
use Modules\Zones\Contracts\ChallengeRecords;
use Modules\Zones\Contracts\DnssecResigning;
use Modules\Zones\Contracts\TsigKeyring;
use Modules\Zones\Contracts\ZoneImport;
use Modules\Zones\Contracts\ZoneTransferPeers;
use Modules\Zones\Jobs\MaintainDnssecJob;
use Modules\Zones\Support\AxfrSource;
use Modules\Zones\Support\Epp\EppTransport;
use Modules\Zones\Support\Epp\TlsEppTransport;
use Modules\Zones\Support\ExpiringZoneKeys;
use Modules\Zones\Support\OwnedTsigKeys;
use Modules\Zones\Support\ZoneChallengeRecords;
use Modules\Zones\Support\ZoneChangesDigest;
use Modules\Zones\Support\ZoneDnssecResigning;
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
        $this->app->bind(AxfrZoneSource::class, AxfrSource::class);
        $this->app->bind(DnssecResigning::class, ZoneDnssecResigning::class);
        // EPP session to a registry (docs/16 C35); tests bind a fake server.
        $this->app->bind(EppTransport::class, fn ($app, array $params): EppTransport => new TlsEppTransport((string) ($params['host'] ?? ''), (int) ($params['port'] ?? 700)));
        // Replaces Core's DatabaseZoneSearch fallback (bound with bindIf).
        $this->app->bind(ZoneSearch::class, ZoneNameSearch::class);
        $this->app->tag([ExpiringZoneKeys::class], ExpiringItems::TAG);
        $this->app->tag([ZoneChangesDigest::class], DigestSection::TAG);
    }

    protected function configureSchedules(Schedule $schedule): void
    {
        $schedule->job(new MaintainDnssecJob)->hourly();
    }
}
