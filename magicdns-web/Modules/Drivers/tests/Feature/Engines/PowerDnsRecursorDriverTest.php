<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PowerDnsRecursor\PowerDnsRecursorDriver;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;

const RECURSOR = 'http://rec.test:8082/api/v1/servers/localhost';

function recursorDriver(): PowerDnsRecursorDriver
{
    return new PowerDnsRecursorDriver(new DriverConnection('powerdns-recursor', 'n1', 'http://rec.test:8082', ['api_key' => 'k']));
}

function forwardZone(string $type, array $destinations): ZoneDTO
{
    return ZoneDTO::fromSnapshot('fwd.test.', 1, ['type' => $type, 'forwarders' => $destinations, 'records' => []]);
}

it('maps forward and stub zones to Forwarded zones with explicit ports', function () {
    Http::fake([RECURSOR.'/zones/fwd.test.' => Http::response([], 404), RECURSOR.'/zones' => Http::response([], 201)]);

    recursorDriver()->pushForwardZone(forwardZone('stub', ['192.0.2.1', '192.0.2.2:5300', '2001:db8::1', '[2001:db8::2]:53']));

    Http::assertSent(fn (Request $r): bool => $r->method() === 'POST' && $r['kind'] === 'Forwarded' && $r['recursion_desired'] === false
        && $r['servers'] === ['192.0.2.1:53', '192.0.2.2:5300', '[2001:db8::1]:53', '[2001:db8::2]:53']);
});

it('updates a changed forward zone and leaves an identical one alone', function () {
    Http::fake([RECURSOR.'/zones/fwd.test.' => Http::sequence()
        ->push(['kind' => 'Forwarded', 'servers' => ['192.0.2.9:53'], 'recursion_desired' => true])
        ->push(null, 204)
        ->push(['kind' => 'Forwarded', 'servers' => ['192.0.2.1:53'], 'recursion_desired' => true]),
    ]);

    expect(recursorDriver()->pushForwardZone(forwardZone('forward', ['192.0.2.1']))->changes)->toBe(1)
        ->and(recursorDriver()->pushForwardZone(forwardZone('forward', ['192.0.2.1']))->changes)->toBe(0);
    Http::assertSentCount(3);
});

it('refuses encrypted destinations instead of downgrading them', function () {
    Http::fake();

    expect(fn () => recursorDriver()->pushForwardZone(forwardZone('forward', ['tls://1.1.1.1@one.one.one.one'])))
        ->toThrow(DriverException::class, 'tls://1.1.1.1@one.one.one.one');
    Http::assertNothingSent();
});
