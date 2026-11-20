<?php

declare(strict_types=1);

use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PowerDnsAuth\PowerDnsAuthDriver;
use Modules\Drivers\Engines\PowerDnsRecursor\PowerDnsRecursorDriver;
use Modules\Drivers\Support\DriverConnection;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;

/*
 * Contract tests against real servers (docs/13 §5):
 *   podman compose -f deploy/dev/drivers.compose.yaml up -d
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 * Endpoints/keys come from the compose file (the only place with dev credentials).
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

/**
 * `--api-key=` and the host port of `service` in deploy/dev/drivers.compose.yaml.
 *
 * @return array{endpoint: string, key: string}
 */
function composeService(string $service): array
{
    $yaml = (string) file_get_contents(base_path('../deploy/dev/drivers.compose.yaml'));
    preg_match('/^  '.preg_quote($service, '/').':\n(.*?)(?=^  \S|\z)/ms', $yaml, $block);
    preg_match('/--api-key=(\S+)/', $block[1] ?? '', $key);
    preg_match('/"(?:127\.0\.0\.1:)?(\d+):(808\d)"/', $block[1] ?? '', $port);

    return ['endpoint' => 'http://127.0.0.1:'.($port[1] ?? '0'), 'key' => $key[1] ?? ''];
}

function realConnection(string $type, string $service): DriverConnection
{
    $s = composeService($service);

    return new DriverConnection($type, null, $s['endpoint'], ['api_key' => $s['key']]);
}

/**
 * Raw read-back from the real server (bypasses the driver).
 */
function readBack(string $service, string $path): Response
{
    $s = composeService($service);

    return Http::withHeaders(['X-API-Key' => $s['key']])->get($s['endpoint'].'/api/v1/servers/localhost'.$path);
}

function contractZone(int $serial, array $records): ZoneDTO
{
    return ZoneDTO::fromSnapshot('contract.test.', $serial, [
        'type' => 'native',
        'soa' => ['primary_ns' => 'ns1.contract.test.', 'admin_email' => 'hostmaster@contract.test', 'refresh' => 3600, 'retry' => 600, 'expire' => 1209600, 'minimum' => 300],
        'records' => $records,
    ]);
}

/**
 * @return array<string, array{ttl: int, records: list<string>}>
 */
function rrsetsOf(array $zone): array
{
    return collect($zone['rrsets'])->mapWithKeys(fn (array $s): array => [
        $s['name'].' '.$s['type'] => ['ttl' => $s['ttl'], 'records' => collect($s['records'])->pluck('content')->sort()->values()->all()],
    ])->all();
}

it('PowerDNS Auth: test, push, diff, pull, DNSSEC, flush and delete against the real server', function () {
    $driver = new PowerDnsAuthDriver(realConnection('powerdns-auth', 'pdns-auth'));
    $driver->deleteZone('contract.test.');

    $test = $driver->testConnection();
    expect($test->ok)->toBeTrue()->and($test->version)->toStartWith('4.9');
    expect($driver->getHealthMetrics()->uptime_s)->toBeInt();

    $records = [
        ['name' => 'contract.test.', 'type' => 'NS', 'content' => 'ns1.contract.test.', 'ttl' => 300, 'priority' => null],
        ['name' => 'contract.test.', 'type' => 'MX', 'content' => 'mail.contract.test.', 'ttl' => 300, 'priority' => 10],
        ['name' => 'www.contract.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60, 'priority' => null],
        ['name' => 'v6.contract.test.', 'type' => 'AAAA', 'content' => '2001:db8::10', 'ttl' => 60, 'priority' => null],
        ['name' => 'txt.contract.test.', 'type' => 'TXT', 'content' => 'v=spf1 "quoted" '.str_repeat('a', 300), 'ttl' => 300, 'priority' => null],
    ];
    expect($driver->pushZone(contractZone(2026112001, $records))->changes)->toBe(6);

    $zone = readBack('pdns-auth', '/zones/contract.test.')->json();
    $sets = rrsetsOf($zone);
    expect($zone['kind'])->toBe('Native')->and($zone['serial'])->toBe(2026112001)->and($zone['soa_edit_api'])->toBe('')
        ->and($sets['contract.test. MX']['records'])->toBe(['10 mail.contract.test.'])
        ->and($sets['www.contract.test. A'])->toBe(['ttl' => 60, 'records' => ['192.0.2.10']]);

    // Same content again → no write. Then a change: TTL + extra A, drop AAAA.
    expect($driver->pushZone(contractZone(2026112001, $records))->changes)->toBe(0);
    $records[2]['ttl'] = 120;
    $records[] = ['name' => 'www.contract.test.', 'type' => 'A', 'content' => '192.0.2.11', 'ttl' => 120, 'priority' => null];
    unset($records[3]);
    expect($driver->pushZone(contractZone(2026112002, array_values($records)))->changes)->toBe(3); // SOA, www A, delete AAAA

    $zone = readBack('pdns-auth', '/zones/contract.test.')->json();
    $sets = rrsetsOf($zone);
    expect($zone['serial'])->toBe(2026112002)
        ->and($sets['www.contract.test. A'])->toBe(['ttl' => 120, 'records' => ['192.0.2.10', '192.0.2.11']])
        ->and($sets)->not->toHaveKey('v6.contract.test. AAAA');

    $pulled = collect($driver->pullZones())->firstWhere('name', 'contract.test.');
    expect($pulled->serial)->toBe(2026112002)
        ->and(collect($pulled->records)->firstWhere('type', 'TXT')['content'])->toBe('v=spf1 "quoted" '.str_repeat('a', 300))
        ->and(collect($pulled->records)->firstWhere('type', 'MX'))->toMatchArray(['content' => 'mail.contract.test.', 'priority' => 10]);

    $dnssec = $driver->enableDnssec('contract.test.');
    expect($dnssec->details['ds'])->not->toBeEmpty()->and($dnssec->details['ds'][0])->toStartWith('contract.test. IN DS ')
        ->and(readBack('pdns-auth', '/zones/contract.test.')->json('dnssec'))->toBeTrue()
        ->and($driver->enableDnssec('contract.test.')->changes)->toBe(0);

    expect($driver->flushCache('www.contract.test.'))->toBeTrue()->and($driver->flushCache())->toBeTrue();

    expect($driver->deleteZone('contract.test.')->changes)->toBe(1)
        ->and(readBack('pdns-auth', '/zones/contract.test.')->status())->toBe(404)
        ->and($driver->deleteZone('contract.test.')->changes)->toBe(0);
});

it('PowerDNS Recursor: forward and stub zones, flush and delete against the real server', function () {
    $driver = new PowerDnsRecursorDriver(realConnection('powerdns-recursor', 'pdns-recursor'));
    $driver->deleteForwardZone('fwd.contract.test.');

    $test = $driver->testConnection();
    expect($test->ok)->toBeTrue()->and($test->version)->toStartWith('5.');

    $forward = fn (string $type, array $to): ZoneDTO => ZoneDTO::fromSnapshot('fwd.contract.test.', 1, ['type' => $type, 'forwarders' => $to]);

    expect($driver->pushForwardZone($forward('forward', ['192.0.2.53', '192.0.2.54:5353']))->changes)->toBe(1)
        ->and(readBack('pdns-recursor', '/zones/fwd.contract.test.')->json())
        ->toMatchArray(['kind' => 'Forwarded', 'servers' => ['192.0.2.53:53', '192.0.2.54:5353'], 'recursion_desired' => true])
        ->and($driver->pushForwardZone($forward('forward', ['192.0.2.53', '192.0.2.54:5353']))->changes)->toBe(0);

    expect($driver->pushForwardZone($forward('stub', ['2001:db8::53']))->changes)->toBe(1)
        ->and(readBack('pdns-recursor', '/zones/fwd.contract.test.')->json())
        ->toMatchArray(['servers' => ['[2001:db8::53]:53'], 'recursion_desired' => false]);

    expect($driver->flushCache('fwd.contract.test.'))->toBeTrue()->and($driver->flushCache())->toBeTrue()
        ->and($driver->getHealthMetrics()->online)->toBeTrue();

    expect($driver->deleteForwardZone('fwd.contract.test.')->changes)->toBe(1)
        // The recursor answers 422 "Could not find domain" (not 404) for an unknown zone.
        ->and(readBack('pdns-recursor', '/zones/fwd.contract.test.')->status())->toBe(422)
        ->and($driver->deleteForwardZone('fwd.contract.test.')->changes)->toBe(0);
});

it('end to end: a managed PowerDNS node receives a linked MagicDNS zone and its record changes', function () {
    $s = composeService('pdns-auth');
    $admin = fn () => apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write', 'zones:write', 'records:write']);
    (new PowerDnsAuthDriver(realConnection('powerdns-auth', 'pdns-auth')))->deleteZone('e2e.test.');

    $node = $admin()->postJson('/api/v1/nodes', [
        'name' => 'pdns-e2e', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'managed', 'endpoint' => $s['endpoint'], 'credentials' => ['api_key' => $s['key']],
    ])->assertCreated()->assertJsonPath('data.status', 'online')->json('data');
    $admin()->postJson('/api/v1/zones', ['name' => 'e2e.test', 'soa_primary_ns' => 'ns1.e2e.test', 'soa_admin_email' => 'hostmaster@e2e.test'])->assertCreated();

    $admin()->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => ['e2e.test']])->assertOk()->assertJsonPath('data.0.status', 'synced');
    $admin()->postJson('/api/v1/zones/e2e.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.99'])->assertCreated();

    $serial = (int) NodeZoneSync::query()->where('node_id', $node['id'])->value('synced_serial');
    $zone = readBack('pdns-auth', '/zones/e2e.test.')->json();
    expect($zone['serial'])->toBe($serial)->and(rrsetsOf($zone)['www.e2e.test. A']['records'])->toBe(['192.0.2.99']);

    $admin()->deleteJson('/api/v1/zones/e2e.test')->assertNoContent();
    expect(readBack('pdns-auth', '/zones/e2e.test.')->status())->toBe(404);

    Node::query()->whereKey($node['id'])->delete();
});
