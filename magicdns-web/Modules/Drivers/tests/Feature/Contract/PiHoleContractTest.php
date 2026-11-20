<?php

declare(strict_types=1);

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PiHole\PiHoleDriver;
use Modules\Drivers\Support\DriverConnection;

/*
 * Contract test against a real Pi-hole v6 (docs/13 §5): `pihole` service of deploy/dev/drivers.compose.yaml.
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

/**
 * @return array{endpoint: string, password: string}
 */
function piholeService(): array
{
    $yaml = (string) file_get_contents(base_path('../deploy/dev/drivers.compose.yaml'));
    preg_match('/^  pihole:\n(.*?)(?=^  \S|\z)/ms', $yaml, $block);
    preg_match('/"(?:127\.0\.0\.1:)?(\d+):80"/', $block[1] ?? '', $port);
    preg_match('/FTLCONF_webserver_api_password: (\S+)/', $block[1] ?? '', $password);

    return ['endpoint' => 'http://127.0.0.1:'.($port[1] ?? '0'), 'password' => $password[1] ?? ''];
}

/**
 * Raw API (read-back bypasses the driver) with one reused session. Waits for FTL first: config writes restart it.
 */
function piholeRaw(): PendingRequest
{
    static $sid = null;
    $s = piholeService();
    for ($i = 0; $i < 40; $i++) {
        try {
            if (is_string($sid) && Http::withHeaders(['X-FTL-SID' => $sid])->get($s['endpoint'].'/api/auth')->json('session.valid') === true) {
                return Http::baseUrl($s['endpoint'].'/api')->withHeaders(['X-FTL-SID' => $sid])->acceptJson();
            }
            $sid = Http::post($s['endpoint'].'/api/auth', ['password' => $s['password']])->json('session.sid');
        } catch (ConnectionException) {
            usleep(500_000);
        }
    }

    throw new RuntimeException('Pi-hole did not come back.');
}

/**
 * After a config write: FTL restarts ~0.5 s after answering and is back ~1.5 s later.
 */
function piholeSettle(): PendingRequest
{
    usleep(2_500_000);

    return piholeRaw();
}

/**
 * @return array{hosts: list<string>, cnames: list<string>}
 */
function piholeLocalDns(): array
{
    $dns = piholeSettle()->get('/config/dns')->json('config.dns');

    return ['hosts' => collect($dns['hosts'])->sort()->values()->all(), 'cnames' => collect($dns['cnameRecords'])->sort()->values()->all()];
}

function piholeZone(array $records): ZoneDTO
{
    return ZoneDTO::fromSnapshot('contract.test.', 1, ['type' => 'native', 'records' => array_map(
        fn (array $r): array => ['name' => $r[0], 'type' => $r[1], 'content' => $r[2], 'ttl' => 300, 'priority' => null],
        $records,
    )]);
}

it('Pi-hole v6: local DNS, lists, domains, groups, clients, flush and health against the real server', function () {
    $s = piholeService();
    $driver = new PiHoleDriver(new DriverConnection('pihole', null, $s['endpoint'], ['password' => $s['password']]));
    $empty = ['default_block_mode' => 'zero_ip', 'global_rules' => [], 'policies' => []];

    // Leftovers of a previous run, then entries MagicDNS must never touch.
    piholeRaw();
    $driver->deleteZone('contract.test.');
    piholeSettle();
    $driver->syncBlocklists([]);
    $driver->syncFilterPolicies($empty);
    $raw = piholeSettle();
    $raw->patch('/config', ['config' => ['dns' => ['hosts' => ['192.0.2.200 keep.example'], 'cnameRecords' => ['keep-alias.example,keep.example']]]])->throw();
    $raw = piholeSettle();
    $raw->delete('/domains/deny/exact/user-own.example');
    $raw->post('/domains/deny/exact', ['domain' => 'user-own.example', 'comment' => 'mine'])->throw();
    $raw->delete('/clients/192.0.2.250');
    $raw->post('/clients', ['client' => '192.0.2.250', 'comment' => 'User laptop'])->throw();
    $defaultLists = collect($raw->get('/lists')->json('lists'))->pluck('address')->all();
    $sessions = count($raw->get('/auth/sessions')->json('sessions'));

    $test = $driver->testConnection();
    expect($test->ok)->toBeTrue()->and($test->version)->toStartWith('v6');
    $health = $driver->getHealthMetrics();
    expect($health->online)->toBeTrue()->and($health->qps)->toBeFloat();

    // Zone → dns.hosts + dns.cnameRecords (MX and wildcard skipped with a warning; the delegated child stays out).
    $records = [
        ['www.contract.test.', 'A', '192.0.2.10'],
        ['v6.contract.test.', 'AAAA', '2001:db8::10'],
        ['alias.contract.test.', 'CNAME', 'www.contract.test.'],
        ['*.wild.contract.test.', 'A', '192.0.2.11'],
        ['contract.test.', 'MX', 'mail.contract.test.'],
        ['child.contract.test.', 'NS', 'ns.child.contract.test.'],
        ['ns.child.contract.test.', 'A', '192.0.2.53'],
    ];
    $pushed = $driver->pushZone(piholeZone($records));
    expect($pushed->changes)->toBe(3)->and($pushed->details['warnings'][0])->toContain('*.A ×1')->toContain('MX ×1')
        ->and(piholeLocalDns())->toBe([
            'hosts' => ['192.0.2.10 www.contract.test', '192.0.2.200 keep.example', '2001:db8::10 v6.contract.test'],
            'cnames' => ['alias.contract.test,www.contract.test,300', 'keep-alias.example,keep.example'],
        ]);

    expect($driver->pushZone(piholeZone($records))->changes)->toBe(0);
    $records[0][2] = '192.0.2.20';
    unset($records[1]);
    expect($driver->pushZone(piholeZone(array_values($records)))->changes)->toBe(3)
        ->and(piholeLocalDns()['hosts'])->toBe(['192.0.2.20 www.contract.test', '192.0.2.200 keep.example']);

    expect($driver->deleteZone('contract.test.')->changes)->toBe(2)
        ->and(piholeLocalDns())->toBe(['hosts' => ['192.0.2.200 keep.example'], 'cnames' => ['keep-alias.example,keep.example']]);
    piholeRaw();
    expect($driver->deleteZone('contract.test.')->changes)->toBe(0);

    // Filters.
    $list = 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt';
    $lists = [['id' => '01JLIST', 'name' => 'AdAway', 'url' => $list, 'sha256' => str_repeat('a', 64), 'entries' => 1]];
    expect($driver->syncBlocklists($lists)->changes)->toBe(1);

    $bundle = [
        'default_block_mode' => 'nxdomain',
        'global_rules' => [
            ['action' => 'deny', 'type' => 'wildcard', 'pattern' => 'ads.contract.example'],
            ['action' => 'allow', 'type' => 'exact', 'pattern' => 'ok.ads.contract.example'],
        ],
        'policies' => [
            ['id' => '01JKIDS', 'name' => 'Kids', 'priority' => 10, 'cidrs' => ['192.0.2.0/28'], 'macs' => ['aa:bb:cc:dd:ee:01'], 'client_ids' => ['tablet-kids'],
                'block_mode' => 'nxdomain', 'blocklist_ids' => ['01JLIST'], 'schedule' => null, 'rewrites' => [],
                'rules' => [['action' => 'deny', 'type' => 'wildcard', 'pattern' => '*.games.contract.example'], ['action' => 'deny', 'type' => 'regex', 'pattern' => '(?<=x)bad']]],
            ['id' => '01JALL', 'name' => 'Everyone', 'priority' => 20, 'cidrs' => [], 'macs' => [], 'client_ids' => [],
                'block_mode' => 'nxdomain', 'blocklist_ids' => [], 'schedule' => null, 'rewrites' => [],
                'rules' => [['action' => 'deny', 'type' => 'exact', 'pattern' => 'social.contract.example']]],
        ],
    ];
    $synced = $driver->syncFilterPolicies($bundle);
    // Client IDs + the lookbehind regex Pi-hole rejects.
    expect($synced->ok)->toBeTrue()->and($synced->details['warnings'])->toHaveCount(2, implode(' | ', $synced->details['warnings']));

    $raw = piholeSettle();
    $group = collect($raw->get('/groups')->json('groups'))->firstWhere('name', 'magicdns_01jkids');
    $clients = collect($raw->get('/clients')->json('clients'))->keyBy('client');
    $domains = collect($raw->get('/domains')->json('domains'))->keyBy(fn (array $d): string => "{$d['type']}|{$d['kind']}|{$d['domain']}");
    $managedList = collect($raw->get('/lists')->json('lists'))->firstWhere('address', $list);

    expect($group['comment'])->toBe('[MagicDNS] Kids')
        ->and($clients['192.0.2.0/28']['groups'])->toBe([$group['id']])
        ->and($clients['aa:bb:cc:dd:ee:01']['groups'])->toBe([$group['id']])
        ->and($clients['192.0.2.250']['comment'])->toBe('User laptop')
        ->and($domains['deny|regex|(^|\.)ads\.contract\.example$']['groups'])->toBe([0, $group['id']])
        ->and($domains['allow|exact|ok.ads.contract.example']['groups'])->toBe([0, $group['id']])
        ->and($domains['deny|regex|\.games\.contract\.example$']['groups'])->toBe([$group['id']])
        ->and($domains['deny|exact|social.contract.example']['groups'])->toBe([0])
        ->and($domains['deny|exact|user-own.example']['comment'])->toBe('mine')
        ->and($managedList)->toMatchArray(['comment' => '[MagicDNS:01JLIST] AdAway', 'groups' => [$group['id']]])
        ->and($raw->get('/config/dns/blocking')->json('config.dns.blocking.mode'))->toBe('NX');

    piholeRaw();
    expect($driver->syncFilterPolicies($bundle)->changes)->toBe(0)
        ->and($driver->syncBlocklists($lists)->changes)->toBe(0)
        ->and($driver->syncCustomRewrites([['domain' => 'www.google.com', 'target' => 'forcesafesearch.google.com']])->details['warnings'])->toHaveCount(1)
        ->and($driver->flushCache())->toBeTrue();

    // Removing everything managed leaves the user's entries; no session is left behind by the driver.
    piholeRaw();
    $driver->syncBlocklists([]);
    $driver->syncFilterPolicies(['default_block_mode' => 'zero_ip', 'global_rules' => [], 'policies' => []]);
    $raw = piholeSettle();
    expect(collect($raw->get('/lists')->json('lists'))->pluck('address')->all())->toBe($defaultLists)
        ->and(collect($raw->get('/domains')->json('domains'))->pluck('domain')->all())->toBe(['user-own.example'])
        ->and(collect($raw->get('/clients')->json('clients'))->pluck('client')->all())->toBe(['192.0.2.250'])
        ->and(collect($raw->get('/groups')->json('groups'))->pluck('name')->all())->toBe(['Default'])
        ->and(count($raw->get('/auth/sessions')->json('sessions')))->toBe($sessions);
});
