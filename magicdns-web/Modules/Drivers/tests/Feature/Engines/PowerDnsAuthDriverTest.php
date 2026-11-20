<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PowerDnsAuth\PowerDnsAuthDriver;
use Modules\Drivers\Engines\PowerDnsAuth\RrsetMapper;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;

const PDNS = 'http://pdns.test:8081/api/v1/servers/localhost';

function pdnsDriver(): PowerDnsAuthDriver
{
    return new PowerDnsAuthDriver(new DriverConnection('powerdns-auth', 'n1', 'http://pdns.test:8081', ['api_key' => 'secret']));
}

function pdnsZone(int $serial = 2026112001): ZoneDTO
{
    return ZoneDTO::fromSnapshot('corp.test.', $serial, [
        'type' => 'native',
        'soa' => ['primary_ns' => 'ns1.corp.test.', 'admin_email' => 'host.master@corp.test', 'refresh' => 3600, 'retry' => 600, 'expire' => 1209600, 'minimum' => 300],
        'records' => [
            ['name' => 'corp.test.', 'type' => 'NS', 'content' => 'ns1.corp.test.', 'ttl' => 300, 'priority' => null],
            ['name' => 'corp.test.', 'type' => 'MX', 'content' => 'mail.corp.test.', 'ttl' => 300, 'priority' => 10],
            ['name' => 'www.corp.test.', 'type' => 'A', 'content' => '192.0.2.10', 'ttl' => 60, 'priority' => null],
            ['name' => 'www.corp.test.', 'type' => 'A', 'content' => '192.0.2.11', 'ttl' => 60, 'priority' => null],
            ['name' => 'txt.corp.test.', 'type' => 'TXT', 'content' => 'say "hi" '.str_repeat('x', 300), 'ttl' => 300, 'priority' => null],
        ],
        'dnssec' => ['enabled' => false],
    ]);
}

it('creates a missing zone as Native with SOA-EDIT-API off and MagicDNS serial', function () {
    Http::fake([PDNS.'/zones/corp.test.' => Http::response(['error' => 'Not Found'], 404), PDNS.'/zones' => Http::response([], 201)]);

    $result = pdnsDriver()->pushZone(pdnsZone());

    expect($result->ok)->toBeTrue()->and($result->changes)->toBe(5);
    Http::assertSent(function (Request $r): bool {
        if ($r->method() !== 'POST') {
            return false;
        }
        $sets = collect($r['rrsets'])->keyBy(fn (array $s): string => $s['name'].'|'.$s['type']);

        return $r->hasHeader('X-API-Key', 'secret') && $r['kind'] === 'Native' && $r['soa_edit_api'] === ''
            && $sets['corp.test.|SOA']['records'][0]['content'] === 'ns1.corp.test. host\.master.corp.test. 2026112001 3600 600 1209600 300'
            && $sets['corp.test.|MX']['records'][0]['content'] === '10 mail.corp.test.'
            && count($sets['www.corp.test.|A']['records']) === 2 && $sets['www.corp.test.|A']['ttl'] === 60
            && str_starts_with($sets['txt.corp.test.|TXT']['records'][0]['content'], '"say \"hi\" xxx')
            && substr_count($sets['txt.corp.test.|TXT']['records'][0]['content'], '" "') === 1;
    });
});

it('patches only the RRsets that differ and deletes the ones MagicDNS does not have', function () {
    $desired = RrsetMapper::desired(pdnsZone(2026112002));
    $existing = collect($desired)->map(fn (array $s): array => [
        'name' => $s['name'], 'type' => $s['type'], 'ttl' => $s['ttl'],
        'records' => array_map(fn (string $c): array => ['content' => $c, 'disabled' => false], $s['records']),
    ])->values()->all();
    // Server state: old serial, one A missing, an extra SRV, everything else equal (case/whitespace differences ignored).
    $existing[0]['records'][0]['content'] = str_replace('2026112002', '2026112001', $existing[0]['records'][0]['content']);
    $existing = array_map(fn (array $s): array => $s['type'] === 'A' ? [...$s, 'records' => [['content' => '192.0.2.10', 'disabled' => false]]] : $s, $existing);
    $existing = array_map(fn (array $s): array => $s['type'] === 'NS' ? [...$s, 'records' => [['content' => 'NS1.corp.test.', 'disabled' => false]]] : $s, $existing);
    $existing[] = ['name' => '_sip._tcp.corp.test.', 'type' => 'SRV', 'ttl' => 300, 'records' => [['content' => '0 5 5060 sip.corp.test.', 'disabled' => false]]];

    Http::fake([
        PDNS.'/zones/corp.test.' => Http::sequence()->push(['name' => 'corp.test.', 'soa_edit_api' => '', 'rrsets' => $existing])->push(null, 204),
    ]);

    $result = pdnsDriver()->pushZone(pdnsZone(2026112002));

    expect($result->changes)->toBe(3);
    Http::assertSent(fn (Request $r): bool => $r->method() === 'PATCH' && collect($r['rrsets'])->map(fn (array $s): string => $s['changetype'].' '.$s['name'].' '.$s['type'])->sort()->values()->all() === [
        'DELETE _sip._tcp.corp.test. SRV', 'REPLACE corp.test. SOA', 'REPLACE www.corp.test. A',
    ]);
});

it('sends nothing when the server already matches', function () {
    $existing = collect(RrsetMapper::desired(pdnsZone()))->map(fn (array $s): array => [
        ...$s, 'records' => array_map(fn (string $c): array => ['content' => $c, 'disabled' => false], $s['records']),
    ])->values()->all();
    Http::fake([PDNS.'/zones/corp.test.' => Http::response(['name' => 'corp.test.', 'soa_edit_api' => '', 'rrsets' => $existing])]);

    expect(pdnsDriver()->pushZone(pdnsZone())->changes)->toBe(0);
    Http::assertSentCount(1);
});

it('maps pulled zones to MagicDNS records with warnings for what it cannot import', function () {
    Http::fake([
        PDNS.'/zones' => Http::response([['name' => 'legacy.test.', 'kind' => 'Master']]),
        PDNS.'/zones/legacy.test.' => Http::response(['name' => 'legacy.test.', 'kind' => 'Master', 'serial' => 7, 'rrsets' => [
            ['name' => 'legacy.test.', 'type' => 'SOA', 'ttl' => 3600, 'records' => [['content' => 'ns.legacy.test. john\.doe.legacy.test. 7 7200 900 604800 60']]],
            ['name' => 'legacy.test.', 'type' => 'MX', 'ttl' => 300, 'records' => [['content' => '20 MX.legacy.test.']]],
            ['name' => 'legacy.test.', 'type' => 'TXT', 'ttl' => 300, 'records' => [['content' => '"v=spf1 " "-all"'], ['content' => '"off"', 'disabled' => true]]],
            ['name' => 'legacy.test.', 'type' => 'HINFO', 'ttl' => 300, 'records' => [['content' => '"PC" "Linux"']]],
        ]]),
    ]);

    [$zone] = pdnsDriver()->pullZones();

    expect($zone->name)->toBe('legacy.test.')->and($zone->serial)->toBe(7)
        ->and($zone->soa)->toMatchArray(['primary_ns' => 'ns.legacy.test.', 'admin_email' => 'john.doe@legacy.test', 'refresh' => 7200, 'minimum' => 60])
        ->and($zone->records)->toBe([
            ['name' => 'legacy.test.', 'type' => 'MX', 'content' => 'mx.legacy.test.', 'priority' => 20, 'ttl' => 300],
            ['name' => 'legacy.test.', 'type' => 'TXT', 'content' => 'v=spf1 -all', 'priority' => null, 'ttl' => 300],
        ])
        ->and($zone->warnings)->toHaveCount(2);
});

it('enables DNSSEC with a CSK when the zone has no active key and returns the SHA-256 DS', function () {
    Http::fake([
        PDNS.'/zones/corp.test./cryptokeys' => Http::sequence()
            ->push([])
            ->push(null, 201)
            ->push([['active' => true, 'ds' => ['12345 13 1 aaaa', '12345 13 2 BBBB', '12345 13 4 cccc']]]),
        PDNS.'/zones/corp.test.' => Http::response(null, 204),
        PDNS.'/zones/corp.test./rectify' => Http::response(['result' => 'Rectified']),
    ]);

    $result = pdnsDriver()->enableDnssec('corp.test.');

    expect($result->details['ds'])->toBe(['corp.test. IN DS 12345 13 2 BBBB']);
    Http::assertSent(fn (Request $r): bool => $r->method() === 'POST' && $r['keytype'] === 'csk' && $r['active'] === true);
    Http::assertSent(fn (Request $r): bool => $r->method() === 'PUT' && $r->url() === PDNS.'/zones/corp.test.' && $r['api_rectify'] === true);
});

it('reports failures without leaking credentials and classifies retries', function () {
    Http::fake([PDNS => Http::response(['error' => 'Unauthorized'], 401), PDNS.'/zones/corp.test.' => Http::response('boom', 503)]);

    $test = pdnsDriver()->testConnection();
    expect($test->ok)->toBeFalse()->and($test->message)->toContain('401')->not->toContain('secret');

    try {
        pdnsDriver()->pushZone(pdnsZone());
        $this->fail('expected DriverException');
    } catch (DriverException $e) {
        expect($e->retryable)->toBeTrue()->and($e->getMessage())->toContain('503');
    }
});

it('sends SRV with its priority column, like MX (docs/14 §3)', function () {
    expect(RrsetMapper::content('SRV', '5 5060 SIP.corp.test.', 10))->toBe('10 5 5060 sip.corp.test.')
        ->and(RrsetMapper::content('PTR', 'Host.corp.test.', null))->toBe('host.corp.test.');
});
