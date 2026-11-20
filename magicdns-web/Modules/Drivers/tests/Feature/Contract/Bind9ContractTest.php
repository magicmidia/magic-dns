<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Bind9\Bind9Driver;
use Modules\Drivers\Engines\Bind9\BindDns;
use Modules\Drivers\Engines\Bind9\BindSsh;
use Modules\Drivers\Engines\Bind9\Tsig;
use Modules\Drivers\Engines\Bind9\ZoneDiff;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use NetDNS2\Resolver;

/*
 * Contract tests against the real BIND 9.20 of deploy/dev/drivers.compose.yaml (service bind9, image built from
 * deploy/dev/drivers/bind9/). Keys come from that directory (the only place with the dev secrets).
 *   podman compose -f deploy/dev/drivers.compose.yaml up -d --build bind9
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

function bind9Dev(string $file): string
{
    return (string) file_get_contents(base_path('../deploy/dev/drivers/bind9/'.$file));
}

function bind9Secret(string $file): string
{
    preg_match('/secret "([^"]+)"/', bind9Dev($file), $m);

    return $m[1] ?? '';
}

/**
 * @param  array<string, mixed>  $overrides
 */
function bind9Connection(array $overrides = [], string $syncMode = DriverConnection::MANAGED): DriverConnection
{
    return new DriverConnection('bind9', null, 'http://127.0.0.1:18083', [
        'bind_mode' => 'dynamic',
        'dns_port' => 10055,
        'tsig_name' => 'magicdns-dev',
        'tsig_algorithm' => 'hmac-sha256',
        'tsig_secret' => bind9Secret('magicdns.key'),
        'rndc_port' => 10953,
        'rndc_secret' => bind9Secret('rndc.key'),
        'ssh_port' => 10022,
        'ssh_user' => 'magicdns',
        'ssh_private_key' => bind9Dev('magicdns_dev_ed25519'),
        'ssh_host_key' => bind9Dev('ssh_host_ed25519_key.pub'),
        ...$overrides,
    ], $syncMode);
}

function bind9Driver(array $overrides = []): Bind9Driver
{
    return app()->make(Bind9Driver::class, ['connection' => bind9Connection($overrides)]);
}

function bind9Ssh(): BindSsh
{
    return new BindSsh('127.0.0.1', 10022, 'magicdns', bind9Dev('magicdns_dev_ed25519'), bind9Dev('ssh_host_ed25519_key.pub'));
}

/**
 * Raw read-back by AXFR (TSIG), bypassing the driver's diff.
 *
 * @return array<string, array{name: string, type: string, ttl: int, records: list<string>}>
 */
function bind9Axfr(string $zone): array
{
    return ZoneDiff::rrsets((new BindDns('127.0.0.1', 10055, new Tsig('magicdns-dev', (string) base64_decode(bind9Secret('magicdns.key')))))->axfr($zone));
}

function bind9Zone(int $serial, array $records, string $name = 'contract9.test.'): ZoneDTO
{
    return ZoneDTO::fromSnapshot($name, $serial, [
        'type' => 'native',
        'soa' => ['primary_ns' => 'ns1.'.$name, 'admin_email' => 'host.master@'.rtrim($name, '.'), 'refresh' => 3600, 'retry' => 600, 'expire' => 1209600, 'minimum' => 300],
        'records' => $records,
    ]);
}

it('BIND9 dynamic: test, create via SSH, push, diff, pull, flush and delete against the real server', function () {
    $driver = bind9Driver();
    $driver->deleteZone('contract9.test.');

    $test = $driver->testConnection();
    expect($test->ok)->toBeTrue()->and($test->version)->toStartWith('9.20');
    expect($driver->getHealthMetrics()->uptime_s)->toBeInt();

    $records = [
        ['name' => 'contract9.test.', 'type' => 'NS', 'content' => 'ns1.contract9.test.', 'ttl' => 300, 'priority' => null],
        ['name' => 'contract9.test.', 'type' => 'MX', 'content' => 'mail.contract9.test.', 'ttl' => 300, 'priority' => 10],
        ['name' => 'ns1.contract9.test.', 'type' => 'A', 'content' => '192.0.2.1', 'ttl' => 300, 'priority' => null],
        ['name' => 'www.contract9.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60, 'priority' => null],
        ['name' => 'v6.contract9.test.', 'type' => 'AAAA', 'content' => '2001:db8::10', 'ttl' => 60, 'priority' => null],
        ['name' => 'txt.contract9.test.', 'type' => 'TXT', 'content' => 'v=spf1 "quoted" '.str_repeat('a', 300), 'ttl' => 300, 'priority' => null],
    ];

    // Creation: zone file + include line over SSH, named-checkzone/checkconf, rndc reconfig.
    expect($driver->pushZone(bind9Zone(2026112001, $records))->changes)->toBe(7);
    expect(bind9Ssh()->read('/etc/bind/magicdns-zones.conf'))->toContain('zone "contract9.test" { type primary;');

    $sets = bind9Axfr('contract9.test.');
    expect($sets['contract9.test.|SOA']['records'][0])->toBe('ns1.contract9.test. host\.master.contract9.test. 2026112001 3600 600 1209600 300')
        ->and($sets['contract9.test.|MX']['records'])->toBe(['10 mail.contract9.test.'])
        ->and($sets['www.contract9.test.|A'])->toMatchArray(['ttl' => 60, 'records' => ['192.0.2.10']]);

    // Same content again → empty diff. Then: TTL + extra A, drop AAAA, new NS → only those RRsets travel.
    expect($driver->pushZone(bind9Zone(2026112001, $records))->changes)->toBe(0);
    $records[3]['ttl'] = 120;
    $records[] = ['name' => 'www.contract9.test.', 'type' => 'A', 'content' => '192.0.2.11', 'ttl' => 120, 'priority' => null];
    $records[4] = ['name' => 'contract9.test.', 'type' => 'NS', 'content' => 'ns2.example.net.', 'ttl' => 300, 'priority' => null];
    $records[0]['content'] = 'ns3.example.net.';
    expect($driver->pushZone(bind9Zone(2026112002, $records))->changes)->toBe(4); // SOA, www A, apex NS, delete AAAA

    $sets = bind9Axfr('contract9.test.');
    $resolver = new Resolver(['nameservers' => ['127.0.0.1'], 'dns_port' => 10055, 'use_tcp' => true, 'recurse' => false]);
    expect($sets['contract9.test.|SOA']['records'][0])->toContain(' 2026112002 ')
        ->and($sets['www.contract9.test.|A'])->toMatchArray(['ttl' => 120, 'records' => ['192.0.2.10', '192.0.2.11']])
        ->and(collect($sets['contract9.test.|NS']['records'])->sort()->values()->all())->toBe(['ns2.example.net.', 'ns3.example.net.'])
        ->and($sets)->not->toHaveKey('v6.contract9.test.|AAAA')
        ->and(count($resolver->query('www.contract9.test', 'A')->answer))->toBe(2);
    expect($driver->pushZone(bind9Zone(2026112002, $records))->changes)->toBe(0);

    $pulled = collect($driver->pullZones())->firstWhere('name', 'contract9.test.');
    expect($pulled->serial)->toBe(2026112002)
        ->and($pulled->soa['admin_email'])->toBe('host.master@contract9.test')
        ->and(collect($pulled->records)->firstWhere('type', 'TXT')['content'])->toBe('v=spf1 "quoted" '.str_repeat('a', 300))
        ->and(collect($pulled->records)->firstWhere('type', 'MX'))->toMatchArray(['content' => 'mail.contract9.test.', 'priority' => 10]);

    expect($driver->flushCache('www.contract9.test.'))->toBeTrue()->and($driver->flushCache())->toBeTrue();

    expect($driver->deleteZone('contract9.test.')->changes)->toBe(1)
        ->and(bind9Ssh()->read('/etc/bind/magicdns-zones.conf'))->not->toContain('contract9.test')
        ->and(bind9Ssh()->read('/var/lib/bind/contract9.test.db'))->toBeNull()
        ->and($driver->deleteZone('contract9.test.')->changes)->toBe(0);
    expect(fn () => bind9Axfr('contract9.test.'))->toThrow(DriverException::class);
});

it('BIND9: a refused named-checkconf rolls the include file back', function () {
    $original = (string) bind9Ssh()->read('/etc/bind/magicdns-zones.conf');
    // A hand-made broken line (primary zone without file): named-checkconf refuses any new content.
    $broken = $original.'zone "broken9.test" { type primary; };'."\n";
    bind9Ssh()->write('/etc/bind/magicdns-zones.conf', $broken);

    try {
        expect(fn () => bind9Driver()->pushZone(bind9Zone(1, [
            ['name' => 'rollback9.test.', 'type' => 'NS', 'content' => 'ns.example.net.', 'ttl' => 300, 'priority' => null],
        ], 'rollback9.test.')))->toThrow(DriverException::class, 'named-checkconf');

        expect(bind9Ssh()->read('/etc/bind/magicdns-zones.conf'))->toBe($broken)
            ->and(bind9Ssh()->read('/var/lib/bind/rollback9.test.db'))->toBeNull();
    } finally {
        bind9Ssh()->write('/etc/bind/magicdns-zones.conf', $original);
    }
});

it('end to end: a managed BIND9 node receives a linked MagicDNS zone and its record changes', function () {
    $admin = fn () => apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write', 'zones:write', 'records:write']);
    bind9Driver()->deleteZone('e2e9.test.');
    $connection = bind9Connection();

    $node = $admin()->postJson('/api/v1/nodes', [
        'name' => 'bind9-e2e', 'driver_type' => 'bind9', 'sync_mode' => 'managed', 'endpoint' => $connection->endpoint, 'credentials' => $connection->credentials,
    ])->assertCreated()->assertJsonPath('data.status', 'online')->json('data');
    // Out-of-zone NS: BIND refuses to load a zone whose in-zone NS has no address.
    $admin()->postJson('/api/v1/zones', ['name' => 'e2e9.test', 'soa_primary_ns' => 'ns.example.net', 'soa_admin_email' => 'hostmaster@e2e9.test'])->assertCreated();

    $admin()->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => ['e2e9.test']])->assertOk()->assertJsonPath('data.0.status', 'synced');
    $admin()->postJson('/api/v1/zones/e2e9.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.99'])->assertCreated();

    $sets = bind9Axfr('e2e9.test.');
    expect($sets['www.e2e9.test.|A']['records'])->toBe(['192.0.2.99'])
        ->and($sets['e2e9.test.|SOA']['records'][0])->toContain(' '.DB::table('node_zone_sync')->where('node_id', $node['id'])->value('synced_serial').' ');

    $admin()->deleteJson('/api/v1/zones/e2e9.test')->assertNoContent();
    expect(fn () => bind9Axfr('e2e9.test.'))->toThrow(DriverException::class);
});

it('BIND9 secondary: grants the transfer on the zone and BIND pulls it from the primary by AXFR with TSIG', function () {
    // Stand-in primary: the PowerDNS Auth container (a real magic-dnsd needs Linux). It serves the zone to BIND by
    // AXFR signed with the same TSIG key; BIND finds it by its compose service name.
    $pdns = 'http://127.0.0.1:18081/api/v1/servers/localhost';
    $pdnsKey = ['X-API-Key' => 'magicdns-dev-pdns-auth'];
    $primary = trim(explode(' ', bind9Ssh()->run('getent hosts pdns-auth')[1])[0]);
    $bindIp = trim(explode(' ', bind9Ssh()->run('hostname -i')[1])[0]);
    expect($primary)->toMatch('/^\d+\.\d+\.\d+\.\d+$/');

    bind9Driver()->deleteZone('secondary9.test.');
    Http::withHeaders($pdnsKey)->delete("{$pdns}/zones/secondary9.test.");
    Http::withHeaders($pdnsKey)->delete("{$pdns}/tsigkeys/magicdns-dev.");
    Http::withHeaders($pdnsKey)->post("{$pdns}/tsigkeys", ['name' => 'magicdns-dev', 'algorithm' => 'hmac-sha256', 'key' => bind9Secret('magicdns.key')])->throw();
    Http::withHeaders($pdnsKey)->post("{$pdns}/zones", [
        'name' => 'secondary9.test.', 'kind' => 'Master', 'nameservers' => [], 'soa_edit_api' => '', 'master_tsig_key_ids' => ['magicdns-dev.'],
        'rrsets' => [
            ['name' => 'secondary9.test.', 'type' => 'SOA', 'ttl' => 300, 'records' => [['content' => 'ns1.secondary9.test. hostmaster.secondary9.test. 7 3600 600 1209600 300', 'disabled' => false]]],
            ['name' => 'secondary9.test.', 'type' => 'NS', 'ttl' => 300, 'records' => [['content' => 'ns.example.net.', 'disabled' => false]]],
            ['name' => 'www.secondary9.test.', 'type' => 'A', 'ttl' => 60, 'records' => [['content' => '192.0.2.77', 'disabled' => false]]],
        ],
    ])->throw();
    Http::withHeaders($pdnsKey)->put("{$pdns}/zones/secondary9.test./metadata/ALLOW-AXFR-FROM", ['kind' => 'ALLOW-AXFR-FROM', 'metadata' => ['0.0.0.0/0']])->throw();

    // The MagicDNS side of the zone (Zones module, through the contract).
    $admin = apiAs(userWithRole(Role::Admin), ['zones:write']);
    $admin->postJson('/api/v1/zones', ['name' => 'secondary9.test', 'soa_primary_ns' => 'ns1.secondary9.test', 'soa_admin_email' => 'hostmaster@secondary9.test'])->assertCreated();

    $driver = bind9Driver(['bind_mode' => 'secondary', 'source_node' => "{$primary}:1053", 'bind_address' => $bindIp]);
    expect($driver->pushZone(bind9Zone(7, [], 'secondary9.test.'))->changes)->toBe(1);

    $zone = DB::table('zones')->where('name', 'secondary9.test.')->first();
    expect(json_decode((string) $zone->transfer_allow, true))->toBe(["{$bindIp}/32"])
        ->and(json_decode((string) $zone->also_notify, true))->toBe([$bindIp])
        ->and(DB::table('tsig_keys')->where('id', $zone->transfer_tsig_key_id)->value('name'))->toBe('magicdns-dev.')
        ->and(bind9Ssh()->read('/etc/bind/magicdns-zones.conf'))->toContain("zone \"secondary9.test\" { type secondary; primaries { {$primary} port 1053 key \"magicdns-dev\"; };");

    // BIND loads the secondary zone and transfers it on its own.
    $answer = [];
    for ($i = 0; $i < 20 && $answer === []; $i++) {
        usleep(250_000);
        try {
            $answer = bind9Axfr('secondary9.test.')['www.secondary9.test.|A']['records'] ?? [];
        } catch (DriverException) {
        }
    }
    expect($answer)->toBe(['192.0.2.77']);

    // Second push: grant already there, BIND only asked to refresh.
    expect($driver->pushZone(bind9Zone(7, [], 'secondary9.test.'))->changes)->toBe(0);

    expect($driver->deleteZone('secondary9.test.')->changes)->toBe(1)
        ->and(json_decode((string) DB::table('zones')->where('name', 'secondary9.test.')->value('transfer_allow'), true))->toBe([]);
    Http::withHeaders($pdnsKey)->delete("{$pdns}/zones/secondary9.test.");
});
