<?php

declare(strict_types=1);

use Modules\Drivers\Engines\GenericRfc\GenericRfcDriver;
use Modules\Drivers\Support\DriverConnection;

it('reads the import list and never deletes zones', function () {
    $driver = new GenericRfcDriver(new DriverConnection('generic-rfc', 'n1', '192.0.2.10:53', ['zones' => "Example.com.\n\n2.0.192.in-addr.arpa, example.com"]));

    expect($driver->zones())->toBe(['example.com', '2.0.192.in-addr.arpa'])
        ->and($driver->deleteZone('example.com.')->details['warnings'][0])->toContain('example.com')
        ->and($driver->capabilities()->zones)->toBeTrue()
        ->and($driver->capabilities()->import_zones)->toBeTrue();
});
