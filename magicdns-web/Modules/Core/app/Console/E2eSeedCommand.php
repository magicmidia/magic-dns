<?php

declare(strict_types=1);

namespace Modules\Core\Console;

use App\Models\User;
use Illuminate\Console\Command;
use Illuminate\Support\Str;
use Modules\Core\Actions\SaveUserAction;
use Modules\Core\Data\UserData;
use Modules\Core\Enums\ApiAbility;
use Modules\Core\Enums\Role;
use Modules\Nodes\Actions\IssueRegistrationTokenAction;
use Modules\Nodes\Models\Cluster;
use Modules\Zones\Actions\CreateTsigKeyAction;
use Modules\Zones\Actions\CreateZoneAction;
use Modules\Zones\Actions\SaveZoneUpdateGrantsAction;
use Modules\Zones\Data\ZoneData;
use Modules\Zones\Enums\TsigAlgorithm;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;

/**
 * Seeds the E2E stack (docs/16 B13, deploy/dev/e2e): two clusters, a zone bound to the first one, an unrestricted
 * zone with an RFC 2136 grant, one registration token per node and an API token, printed as JSON on stdout for the
 * test harness. Development only; running it again reuses what exists and issues fresh tokens.
 */
class E2eSeedCommand extends Command
{
    protected $signature = 'magicdns:e2e:seed';

    protected $description = 'Seed the E2E stack and print its tokens as JSON';

    /** Fixed dev-only secret so the harness can sign UPDATEs (base64 of 32 bytes). */
    private const TSIG_SECRET = 'bWFnaWNkbnMtZTJlLXVwZGF0ZS1rZXktMzItYnl0ZXM=';

    public function handle(
        CreateZoneAction $zones,
        IssueRegistrationTokenAction $registration,
        CreateTsigKeyAction $tsig,
        SaveZoneUpdateGrantsAction $grants,
        SaveUserAction $users,
    ): int {
        if (app()->isProduction()) {
            $this->error('magicdns:e2e:seed não roda em produção.');

            return self::FAILURE;
        }

        $a = Cluster::query()->firstOrCreate(['name' => 'e2e-a']);
        $b = Cluster::query()->firstOrCreate(['name' => 'e2e-b']);
        $open = $this->zone($zones, 'open.e2e.test.', []);
        $bound = $this->zone($zones, 'bound.e2e.test.', [$a->id]);

        if (! TsigKey::query()->where('name', 'e2e-update.')->exists()) {
            $tsig->handle('e2e-update.', TsigAlgorithm::HmacSha256, self::TSIG_SECRET);
        }
        $grants->handle($open, [['tsig_key' => 'e2e-update.', 'types' => ['A', 'TXT']]]);

        $user = User::query()->where('email', 'e2e@magicdns.test')->first()
            ?? $users->handle(new UserData(name: 'E2E', email: 'e2e@magicdns.test', role: Role::Admin, password: Str::random(32)));

        $this->line((string) json_encode([
            'api_token' => $user->createToken('e2e', array_column(ApiAbility::cases(), 'value'))->plainTextToken,
            'clusters' => ['e2e-a' => $a->id, 'e2e-b' => $b->id],
            'zones' => ['open' => $open->name, 'bound' => $bound->name],
            'tsig' => ['name' => 'e2e-update.', 'algorithm' => 'hmac-sha256', 'secret' => self::TSIG_SECRET],
            // One key per line (pretty print): the node containers read their token with sed.
            'registration' => [
                'node-a' => $registration->handle('node-a', $a->id)['token'],
                'node-b' => $registration->handle('node-b', $b->id)['token'],
            ],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        return self::SUCCESS;
    }

    /**
     * @param  list<string>  $clusterIds  empty = served by every node
     */
    private function zone(CreateZoneAction $zones, string $name, array $clusterIds): Zone
    {
        return Zone::query()->where('name', $name)->first()
            ?? $zones->handle(new ZoneData(
                name: $name,
                soa_primary_ns: 'ns1.'.$name,
                soa_admin_email: 'hostmaster@'.rtrim($name, '.'),
                cluster_ids: $clusterIds,
            ));
    }
}
