<?php

declare(strict_types=1);

use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Unbound\UnboundDriver;
use Modules\Drivers\Support\DriverConnection;

/*
 * Contract test against the Unbound of deploy/dev/drivers.compose.yaml (service unbound): remote-control TLS on
 * 127.0.0.1:18953, keys generated on first start in deploy/dev/drivers/unbound/keys/.
 *   podman compose -f deploy/dev/drivers.compose.yaml up -d --build unbound
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

function unboundDevKey(string $file): string
{
    return (string) file_get_contents(base_path('../deploy/dev/drivers/unbound/keys/'.$file));
}

it('Unbound: status, local data, forward zones and flush against the real server', function () {
    $driver = app()->make(UnboundDriver::class, ['connection' => new DriverConnection('unbound', null, '127.0.0.1:18953', [
        'server_cert' => unboundDevKey('unbound_server.pem'),
        'control_cert' => unboundDevKey('unbound_control.pem'),
        'control_key' => unboundDevKey('unbound_control.key'),
    ])]);
    $zone = fn (string $ip): ZoneDTO => ZoneDTO::fromSnapshot('unbound.test.', 1, ['type' => 'native', 'records' => [
        ['name' => 'www.unbound.test.', 'type' => 'A', 'content' => $ip, 'ttl' => 60, 'priority' => null],
    ]]);
    $forward = ZoneDTO::fromSnapshot('fwd.unbound.test.', 1, ['type' => 'forward', 'forwarders' => ['192.0.2.53'], 'records' => []]);

    expect($driver->testConnection()->ok)->toBeTrue()
        ->and($driver->getHealthMetrics()->uptime_s)->toBeInt()
        ->and($driver->pushZone($zone('192.0.2.10'))->changes)->toBeGreaterThan(0)
        ->and($driver->pushZone($zone('192.0.2.10'))->changes)->toBe(0)
        ->and($driver->pushZone($zone('192.0.2.11'))->changes)->toBe(1)
        ->and($driver->pushForwardZone($forward)->changes)->toBe(1)
        ->and($driver->pushForwardZone($forward)->changes)->toBe(0)
        ->and($driver->flushCache('www.unbound.test.'))->toBeTrue();

    expect($driver->deleteForwardZone('fwd.unbound.test.')->changes)->toBe(1)
        ->and($driver->deleteZone('unbound.test.')->changes)->toBe(1);
});
