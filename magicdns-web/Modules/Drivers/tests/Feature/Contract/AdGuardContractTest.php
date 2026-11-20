<?php

declare(strict_types=1);

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\AdGuard\AdGuardDriver;
use Modules\Drivers\Support\DriverConnection;

/*
 * Contract test against a real AdGuard Home (docs/13 §5): `adguard` service of deploy/dev/drivers.compose.yaml.
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

/**
 * Endpoint and Basic credentials of the `adguard` service (documented in its compose comment).
 *
 * @return array{endpoint: string, username: string, password: string}
 */
function adguardService(): array
{
    $yaml = (string) file_get_contents(base_path('../deploy/dev/drivers.compose.yaml'));
    preg_match('/^  adguard:\n(.*?)(?=^  \S|\z)/ms', $yaml, $block);
    preg_match('/"(?:127\.0\.0\.1:)?(\d+):3000"/', $block[1] ?? '', $port);
    preg_match('/Basic ([^:\s]+):([^;\s)]+)/', $yaml, $auth);

    return ['endpoint' => 'http://127.0.0.1:'.($port[1] ?? '0'), 'username' => $auth[1] ?? '', 'password' => $auth[2] ?? ''];
}

function adguardRaw(): PendingRequest
{
    $s = adguardService();

    return Http::baseUrl($s['endpoint'].'/control')->withBasicAuth($s['username'], $s['password'])->acceptJson();
}

/**
 * @return list<string> "domain answer" of the rewrites on the server
 */
function adguardRewrites(): array
{
    return collect(adguardRaw()->get('/rewrite/list')->json())->map(fn (array $r): string => "{$r['domain']} {$r['answer']}")->sort()->values()->all();
}

function adguardZone(array $records): ZoneDTO
{
    return ZoneDTO::fromSnapshot('contract.test.', 1, ['type' => 'native', 'records' => array_map(
        fn (array $r): array => ['name' => $r[0], 'type' => $r[1], 'content' => $r[2], 'ttl' => 300, 'priority' => null],
        $records,
    )]);
}

it('AdGuard Home: rewrites, lists, rules, clients, flush and health against the real server', function () {
    $s = adguardService();
    $driver = new AdGuardDriver(new DriverConnection('adguard', null, $s['endpoint'], ['username' => $s['username'], 'password' => $s['password']]));
    $empty = ['default_block_mode' => 'zero_ip', 'global_rules' => [], 'policies' => []];

    // Leftovers of a previous run, then entries MagicDNS must never touch.
    $driver->deleteZone('contract.test.');
    $driver->syncBlocklists([]);
    $driver->syncFilterPolicies($empty);
    adguardRaw()->post('/rewrite/delete', ['domain' => 'keep.example', 'answer' => '192.0.2.200']);
    adguardRaw()->post('/rewrite/add', ['domain' => 'keep.example', 'answer' => '192.0.2.200'])->throw();
    adguardRaw()->post('/filtering/set_rules', ['rules' => ['||user-own.example^']])->throw();
    adguardRaw()->post('/clients/delete', ['name' => 'User laptop']);
    adguardRaw()->post('/clients/add', ['name' => 'User laptop', 'ids' => ['192.0.2.250'], 'use_global_settings' => true, 'use_global_blocked_services' => true])->throw();

    $test = $driver->testConnection();
    expect($test->ok)->toBeTrue()->and($test->version)->toStartWith('v');
    $health = $driver->getHealthMetrics();
    expect($health->online)->toBeTrue()->and($health->uptime_s)->toBeInt()->and($health->qps)->toBeFloat();

    // Zone → rewrites (MX skipped with a warning; the delegated child stays out).
    $records = [
        ['www.contract.test.', 'A', '192.0.2.10'],
        ['v6.contract.test.', 'AAAA', '2001:db8::10'],
        ['alias.contract.test.', 'CNAME', 'www.contract.test.'],
        ['*.wild.contract.test.', 'A', '192.0.2.11'],
        ['contract.test.', 'MX', 'mail.contract.test.'],
        ['child.contract.test.', 'NS', 'ns.child.contract.test.'],
        ['ns.child.contract.test.', 'A', '192.0.2.53'],
    ];
    $pushed = $driver->pushZone(adguardZone($records));
    expect($pushed->changes)->toBe(4)->and($pushed->details['warnings'][0])->toContain('MX ×1')
        ->and(adguardRewrites())->toBe([
            '*.wild.contract.test 192.0.2.11', 'alias.contract.test www.contract.test', 'keep.example 192.0.2.200',
            'v6.contract.test 2001:db8::10', 'www.contract.test 192.0.2.10',
        ]);

    expect($driver->pushZone(adguardZone($records))->changes)->toBe(0);
    $records[0][2] = '192.0.2.20';
    unset($records[1]);
    expect($driver->pushZone(adguardZone(array_values($records)))->changes)->toBe(3)
        ->and(adguardRewrites())->toContain('www.contract.test 192.0.2.20')->not->toContain('v6.contract.test 2001:db8::10');

    expect($driver->deleteZone('contract.test.')->changes)->toBe(3)
        ->and(adguardRewrites())->toBe(['keep.example 192.0.2.200'])
        ->and($driver->deleteZone('contract.test.')->changes)->toBe(0);

    // Filters.
    $list = 'https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt';
    expect($driver->syncBlocklists([['id' => '01JLIST', 'name' => 'AdAway', 'url' => $list, 'sha256' => str_repeat('a', 64), 'entries' => 1]])->changes)->toBe(1)
        ->and(collect(adguardRaw()->get('/filtering/status')->json('filters'))->firstWhere('url', $list))->toMatchArray(['name' => 'MagicDNS: AdAway', 'enabled' => true]);

    $bundle = [
        'default_block_mode' => 'zero_ip',
        'global_rules' => [
            ['action' => 'deny', 'type' => 'wildcard', 'pattern' => 'ads.contract.example'],
            ['action' => 'allow', 'type' => 'exact', 'pattern' => 'ok.ads.contract.example'],
        ],
        'policies' => [
            ['id' => '01JKIDS', 'name' => 'Kids', 'priority' => 10, 'cidrs' => ['192.0.2.0/28'], 'macs' => [], 'client_ids' => ['tablet-kids'],
                'block_mode' => 'zero_ip', 'blocklist_ids' => ['01JLIST'], 'schedule' => [[0, 60]],
                'rules' => [['action' => 'deny', 'type' => 'exact', 'pattern' => 'games.contract.example']],
                'rewrites' => [['domain' => 'www.google.com', 'target' => 'forcesafesearch.google.com']]],
            ['id' => '01JALL', 'name' => 'Everyone', 'priority' => 20, 'cidrs' => [], 'macs' => [], 'client_ids' => [],
                'block_mode' => 'zero_ip', 'blocklist_ids' => [], 'schedule' => null, 'rewrites' => [],
                'rules' => [['action' => 'deny', 'type' => 'regex', 'pattern' => '^social[0-9]+\.contract\.example$']]],
        ],
    ];
    $synced = $driver->syncFilterPolicies($bundle);
    expect($synced->ok)->toBeTrue()->and($synced->details['warnings'] ?? [])->toHaveCount(2); // schedule + global lists

    $clients = collect(adguardRaw()->get('/clients')->json('clients'))->keyBy('name');
    expect($clients['MagicDNS: Kids'])->toMatchArray(['ids' => ['192.0.2.0/28', 'tablet-kids'], 'use_global_settings' => false])
        ->and($clients['MagicDNS: Kids']['safe_search']['enabled'])->toBeTrue()
        ->and($clients)->toHaveKey('User laptop');

    $rules = adguardRaw()->get('/filtering/status')->json('user_rules');
    expect($rules[0])->toBe('||user-own.example^')->and($rules)->toContain(AdGuardDriver::RULES_BEGIN, AdGuardDriver::RULES_END);

    $check = fn (string $name, string $client): string => (string) adguardRaw()->get('/filtering/check_host', ['name' => $name, 'client' => $client])->json('reason');
    expect($check('games.contract.example', '192.0.2.5'))->toBe('FilteredBlackList')
        ->and($check('games.contract.example', '198.51.100.1'))->toStartWith('NotFiltered')
        ->and($check('x.ads.contract.example', '198.51.100.1'))->toBe('FilteredBlackList')
        ->and($check('ok.ads.contract.example', '198.51.100.1'))->toBe('NotFilteredWhiteList')
        ->and($check('social7.contract.example', '198.51.100.1'))->toBe('FilteredBlackList')
        ->and($check('social7.contract.example', '192.0.2.5'))->toStartWith('NotFiltered') // Kids wins over the catch-all
        ->and(adguardRaw()->get('/dns_info')->json('blocking_mode'))->toBe('null_ip');

    expect($driver->syncFilterPolicies($bundle)->changes)->toBe(0)
        ->and($driver->syncBlocklists([['id' => '01JLIST', 'name' => 'AdAway', 'url' => $list, 'sha256' => str_repeat('a', 64), 'entries' => 1]])->changes)->toBe(0)
        ->and($driver->syncCustomRewrites($bundle['policies'][0]['rewrites'])->ok)->toBeTrue()
        ->and($driver->flushCache())->toBeTrue();

    // Removing everything managed leaves the user's entries.
    $driver->syncBlocklists([]);
    $driver->syncFilterPolicies($empty);
    expect(adguardRaw()->get('/filtering/status')->json('user_rules'))->toBe(['||user-own.example^'])
        ->and(collect(adguardRaw()->get('/filtering/status')->json('filters'))->pluck('url'))->not->toContain($list)
        ->and(collect(adguardRaw()->get('/clients')->json('clients'))->pluck('name')->all())->toBe(['User laptop']);
});
