<?php

declare(strict_types=1);

use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Bind9\Bind9Driver;
use Modules\Drivers\Engines\GenericRfc\GenericRfcDriver;
use Modules\Drivers\Support\DriverConnection;

/*
 * Generic RFC driver against the BIND 9.20 of deploy/dev/drivers.compose.yaml (service bind9) as "any RFC server":
 * the zone is created with the BIND9 driver (RFC 2136 cannot), then read and written only by AXFR/UPDATE with TSIG.
 *   podman compose -f deploy/dev/drivers.compose.yaml up -d --build bind9
 *   $env:MAGICDNS_CONTRACT_TESTS=1; vendor/bin/pest --group=containers
 */
pest()->group('containers');

beforeEach(function () {
    if (getenv('MAGICDNS_CONTRACT_TESTS') !== '1') {
        $this->markTestSkipped('Set MAGICDNS_CONTRACT_TESTS=1 and start deploy/dev/drivers.compose.yaml.');
    }
});

function rfcDevFile(string $file): string
{
    return (string) file_get_contents(base_path('../deploy/dev/drivers/bind9/'.$file));
}

function rfcDevSecret(string $file): string
{
    preg_match('/secret "([^"]+)"/', rfcDevFile($file), $m);

    return $m[1] ?? '';
}

function rfcZone(int $serial, string $www): ZoneDTO
{
    return ZoneDTO::fromSnapshot('rfc.test.', $serial, [
        'type' => 'native',
        'soa' => ['primary_ns' => 'ns1.rfc.test.', 'admin_email' => 'hostmaster@rfc.test', 'refresh' => 3600, 'retry' => 600, 'expire' => 1209600, 'minimum' => 300],
        'records' => [
            ['name' => 'rfc.test.', 'type' => 'NS', 'content' => 'ns1.rfc.test.', 'ttl' => 300, 'priority' => null],
            ['name' => 'ns1.rfc.test.', 'type' => 'A', 'content' => '192.0.2.1', 'ttl' => 300, 'priority' => null],
            ['name' => 'www.rfc.test.', 'type' => 'A', 'content' => $www, 'ttl' => 60, 'priority' => null],
        ],
    ]);
}

it('Generic RFC: test, UPDATE diff, import and delete warning against a real server', function () {
    $bind = app()->make(Bind9Driver::class, ['connection' => new DriverConnection('bind9', null, 'http://127.0.0.1:18083', [
        'bind_mode' => 'dynamic', 'dns_port' => 10055, 'tsig_name' => 'magicdns-dev', 'tsig_algorithm' => 'hmac-sha256',
        'tsig_secret' => rfcDevSecret('magicdns.key'), 'rndc_port' => 10953, 'rndc_secret' => rfcDevSecret('rndc.key'),
        'ssh_port' => 10022, 'ssh_user' => 'magicdns', 'ssh_private_key' => rfcDevFile('magicdns_dev_ed25519'),
        'ssh_host_key' => rfcDevFile('ssh_host_ed25519_key.pub'),
    ])]);
    $bind->deleteZone('rfc.test.');
    $bind->pushZone(rfcZone(2026120201, '192.0.2.10'));

    $rfc = new GenericRfcDriver(new DriverConnection('generic-rfc', null, '127.0.0.1:10055', [
        'tsig_name' => 'magicdns-dev', 'tsig_algorithm' => 'hmac-sha256', 'tsig_secret' => rfcDevSecret('magicdns.key'), 'zones' => 'rfc.test',
    ]));

    try {
        expect($rfc->testConnection()->ok)->toBeTrue()
            ->and($rfc->pushZone(rfcZone(2026120201, '192.0.2.10'))->changes)->toBe(0)
            ->and($rfc->pushZone(rfcZone(2026120202, '192.0.2.20'))->changes)->toBe(2); // SOA + www A

        $pulled = $rfc->pullZones()[0];
        expect($pulled->serial)->toBe(2026120202)
            ->and(collect($pulled->records)->firstWhere('name', 'www.rfc.test.')['content'])->toBe('192.0.2.20')
            ->and($rfc->deleteZone('rfc.test.')->details['warnings'])->toHaveCount(1);
    } finally {
        $bind->deleteZone('rfc.test.');
    }
});
