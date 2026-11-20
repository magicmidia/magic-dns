<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\AdGuard\AdGuardDriver;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\FilterPolicyPlan;

const ADGUARD = 'http://agh.test:3000/control';

function adguardDriver(): AdGuardDriver
{
    return new AdGuardDriver(new DriverConnection('adguard', 'n1', 'http://agh.test:3000', ['username' => 'u', 'password' => 'p']));
}

it('converges only the rewrites inside the zone and outside delegations', function () {
    Http::fake([
        ADGUARD.'/rewrite/list' => Http::response([
            ['domain' => 'keep.example', 'answer' => '192.0.2.200', 'enabled' => true],
            ['domain' => 'old.zone.test', 'answer' => '192.0.2.1', 'enabled' => true],
            ['domain' => 'www.zone.test', 'answer' => '192.0.2.10', 'enabled' => false],
            ['domain' => 'ns.child.zone.test', 'answer' => '192.0.2.53', 'enabled' => true],
        ]),
        ADGUARD.'/rewrite/*' => Http::response('OK'),
    ]);

    $result = adguardDriver()->pushZone(ZoneDTO::fromSnapshot('zone.test.', 1, ['type' => 'native', 'records' => [
        ['name' => 'www.zone.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60],
        ['name' => 'zone.test.', 'type' => 'TXT', 'content' => 'x', 'ttl' => 60],
        ['name' => 'child.zone.test.', 'type' => 'NS', 'content' => 'ns.child.zone.test.', 'ttl' => 60],
    ]]));

    $writes = collect(Http::recorded())->map(fn (array $pair): string => str_replace(ADGUARD, '', $pair[0]->url()).' '.($pair[0]['domain'] ?? ''))
        ->filter(fn (string $w): bool => ! str_starts_with($w, '/rewrite/list'))->values()->all();
    // The disabled copy of www is deleted and added again; keep.example and the child's glue are not MagicDNS's.
    expect($writes)->toBe(['/rewrite/delete old.zone.test', '/rewrite/delete www.zone.test', '/rewrite/add www.zone.test'])
        ->and($result->changes)->toBe(3)
        ->and($result->details['warnings'][0])->toContain('TXT ×1');
});

it('maps rules with $important and per-client modifiers inside the managed block', function () {
    Http::fake([
        ADGUARD.'/clients' => Http::response(['clients' => null]),
        ADGUARD.'/filtering/status' => Http::response(['user_rules' => ['||mine.example^', AdGuardDriver::RULES_BEGIN, '||stale.example^', AdGuardDriver::RULES_END, '@@||mine-too.example^']]),
        ADGUARD.'/dns_info' => Http::response(['blocking_mode' => 'null_ip']),
        ADGUARD.'/*' => Http::response('OK'),
    ]);

    adguardDriver()->syncFilterPolicies([
        'default_block_mode' => 'zero_ip',
        'global_rules' => [['action' => 'deny', 'type' => 'wildcard', 'pattern' => '*.ads.example']],
        'policies' => [
            ['id' => 'p1', 'name' => "Kid's", 'cidrs' => ['192.0.2.0/24'], 'macs' => [], 'client_ids' => [], 'rewrites' => [],
                'rules' => [['action' => 'allow', 'type' => 'exact', 'pattern' => 'Ok.Example.']]],
            ['id' => 'p2', 'name' => 'All', 'cidrs' => [], 'macs' => [], 'client_ids' => [],
                'rules' => [['action' => 'deny', 'type' => 'regex', 'pattern' => '^a/b$']]],
        ],
    ]);

    Http::assertSent(fn (Request $r): bool => $r->url() === ADGUARD.'/filtering/set_rules' && $r['rules'] === [
        '||mine.example^', '@@||mine-too.example^', AdGuardDriver::RULES_BEGIN,
        '||*.ads.example^$important',
        "@@|ok.example^\$important,client='MagicDNS: Kids'",
        "/^a\\/b$/\$important,client=~'MagicDNS: Kids'",
        AdGuardDriver::RULES_END,
    ]);
    Http::assertSent(fn (Request $r): bool => $r->url() === ADGUARD.'/clients/add' && $r['ids'] === ['192.0.2.0/24'] && $r['use_global_settings'] === true);
    Http::assertNotSent(fn (Request $r): bool => $r->url() === ADGUARD.'/dns_config');
});

it('turns a list AdGuard cannot download into a warning and keeps going', function () {
    Http::fake([
        ADGUARD.'/filtering/status' => Http::response(['filters' => [['name' => 'MagicDNS: Gone', 'url' => 'https://gone.test/l.txt', 'enabled' => true]]]),
        ADGUARD.'/filtering/add_url' => Http::sequence()->push('Couldn\'t fetch filter from URL', 400)->push('OK', 200),
        ADGUARD.'/filtering/remove_url' => Http::response('OK'),
    ]);

    $result = adguardDriver()->syncBlocklists([
        ['id' => 'a', 'name' => 'Broken', 'url' => 'https://broken.test/l.txt', 'sha256' => '', 'entries' => 0],
        ['id' => 'b', 'name' => 'Fine', 'url' => 'https://fine.test/l.txt', 'sha256' => '', 'entries' => 0],
    ]);

    expect($result->ok)->toBeTrue()->and($result->changes)->toBe(2)->and($result->details['warnings'])->toHaveCount(1);
    Http::assertSent(fn (Request $r): bool => str_ends_with($r->url(), '/remove_url') && $r['url'] === 'https://gone.test/l.txt');
});

it('keeps priority when engines pick policies by target', function () {
    $plan = FilterPolicyPlan::from([
        ['name' => 'A', 'cidrs' => ['10.0.0.0/8'], 'macs' => ['AA:BB:CC:DD:EE:FF'], 'client_ids' => [], 'schedule' => [[0, 60]], 'block_mode' => 'zero_ip'],
        ['name' => 'B', 'cidrs' => ['10.0.0.0/8'], 'macs' => [], 'client_ids' => ['tv'], 'block_mode' => 'nxdomain'],
        ['name' => 'C', 'cidrs' => ['10.0.0.0/8'], 'macs' => [], 'client_ids' => []],
        ['name' => 'All', 'cidrs' => [], 'macs' => [], 'client_ids' => []],
        ['name' => 'Late', 'cidrs' => ['192.0.2.0/24'], 'macs' => [], 'client_ids' => []],
    ], 'zero_ip');

    expect(array_column($plan->targeted, 'name'))->toBe(['A', 'B'])
        ->and($plan->targeted[0]['macs'])->toBe(['aa:bb:cc:dd:ee:ff'])
        ->and($plan->targeted[1]['cidrs'])->toBe([])->and($plan->targeted[1]['client_ids'])->toBe(['tv'])
        ->and($plan->catchAll['name'])->toBe('All')
        // schedule A, block mode B, 10/8 claimed twice, Late unreachable.
        ->and($plan->warnings)->toHaveCount(5);
});
