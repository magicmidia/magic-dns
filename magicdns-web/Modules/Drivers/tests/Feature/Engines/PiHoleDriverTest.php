<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PiHole\PiHoleDriver;
use Modules\Drivers\Support\DriverConnection;

const PIHOLE = 'http://pihole.test/api';

function piholeDriver(): PiHoleDriver
{
    return new PiHoleDriver(new DriverConnection('pihole', 'n1', 'http://pihole.test', ['password' => 'secret']));
}

function piholeLogin(string $sid = 'sid-1'): array
{
    return ['session' => ['valid' => true, 'sid' => $sid, 'validity' => 1800]];
}

it('renews an expired session once and always logs out', function () {
    Http::fake([
        PIHOLE.'/auth' => Http::sequence()->push(piholeLogin('sid-1'))->push(piholeLogin('sid-2'))->push(null, 204),
        PIHOLE.'/info/version' => Http::sequence()->push(['error' => ['key' => 'unauthorized', 'message' => 'Unauthorized']], 401)
            ->push(['version' => ['core' => ['local' => ['version' => 'v6.6']]]]),
    ]);

    expect(piholeDriver()->testConnection())->ok->toBeTrue()->version->toBe('v6.6');

    $sent = collect(Http::recorded())->map(fn (array $p): string => $p[0]->method().' '.str_replace(PIHOLE, '', $p[0]->url()).' '.($p[0]->header('X-FTL-SID')[0] ?? '-'))->all();
    expect($sent)->toBe(['POST /auth -', 'GET /info/version sid-1', 'POST /auth -', 'GET /info/version sid-2', 'DELETE /auth sid-2']);
});

it('replaces only the managed local DNS entries in one PATCH', function () {
    Http::fake([
        PIHOLE.'/auth' => Http::sequence()->push(piholeLogin())->push(null, 204),
        PIHOLE.'/config/dns/hosts' => Http::response(['config' => ['dns' => ['hosts' => [
            '192.0.2.200 keep.example', '192.0.2.9 old.zone.test', '192.0.2.8 multi.zone.test other.example',
        ]]]]),
        PIHOLE.'/config/dns/cnameRecords' => Http::response(['config' => ['dns' => ['cnameRecords' => ['a.zone.test,b.zone.test', 'x.example,y.example']]]]),
        PIHOLE.'/config' => Http::response(['config' => []]),
    ]);

    $result = piholeDriver()->pushZone(ZoneDTO::fromSnapshot('zone.test.', 1, ['type' => 'native', 'records' => [
        ['name' => 'www.zone.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60],
        ['name' => 'alias.zone.test.', 'type' => 'CNAME', 'content' => 'www.zone.test.', 'ttl' => 120],
        ['name' => '*.wild.zone.test.', 'type' => 'A', 'content' => '192.0.2.11', 'ttl' => 60],
    ]]));

    Http::assertSent(fn (Request $r): bool => $r->method() === 'PATCH' && $r['config']['dns'] === [
        'hosts' => ['192.0.2.200 keep.example', '192.0.2.8 multi.zone.test other.example', '192.0.2.10 www.zone.test'],
        'cnameRecords' => ['x.example,y.example', 'alias.zone.test,www.zone.test,120'],
    ]);
    expect($result->changes)->toBe(4)->and($result->details['warnings'][0])->toContain('*.A ×1');
});

it('maps MagicDNS patterns to Pi-hole domains', function (string $type, string $pattern, string $kind, string $domain) {
    expect(PiHoleDriver::domain(['action' => 'deny', 'type' => $type, 'pattern' => $pattern]))
        ->toBe(['type' => 'deny', 'kind' => $kind, 'domain' => $domain]);
})->with([
    ['exact', 'Ads.Example.', 'exact', 'ads.example'],
    ['wildcard', 'ads.example', 'regex', '(^|\.)ads\.example$'],
    ['wildcard', '*.ads.example', 'regex', '\.ads\.example$'],
    ['regex', '^ad[0-9]+\.example$', 'regex', '^ad[0-9]+\.example$'],
]);

it('keeps syncing when Pi-hole rejects one rule', function () {
    Http::fake([
        PIHOLE.'/auth' => Http::sequence()->push(piholeLogin())->push(null, 204),
        PIHOLE.'/groups' => Http::response(['groups' => [['name' => 'Default', 'id' => 0, 'comment' => '', 'enabled' => true]]]),
        PIHOLE.'/clients' => Http::response(['clients' => []]),
        PIHOLE.'/domains' => Http::response(['domains' => []]),
        PIHOLE.'/domains/deny/regex' => Http::response(['error' => ['key' => 'regex_error', 'message' => 'Regex validation failed', 'hint' => 'Invalid regexp']], 400),
        PIHOLE.'/domains/deny/exact' => Http::response(['domains' => []], 201),
        PIHOLE.'/lists?type=block' => Http::response(['lists' => []]),
        PIHOLE.'/config/dns/blocking' => Http::response(['config' => ['dns' => ['blocking' => ['mode' => 'NULL']]]]),
    ]);

    $result = piholeDriver()->syncFilterPolicies(['default_block_mode' => 'zero_ip', 'policies' => [], 'global_rules' => [
        ['action' => 'deny', 'type' => 'regex', 'pattern' => '(?<=x)bad'],
        ['action' => 'deny', 'type' => 'exact', 'pattern' => 'ads.example'],
    ]]);

    expect($result->ok)->toBeTrue()->and($result->changes)->toBe(1)
        ->and($result->details['warnings'][0])->toContain('HTTP 400')->not->toContain('Regex validation failed');
    Http::assertSent(fn (Request $r): bool => str_ends_with($r->url(), '/domains/deny/exact') && $r['groups'] === [0] && $r['comment'] === PiHoleDriver::MARK);
});
