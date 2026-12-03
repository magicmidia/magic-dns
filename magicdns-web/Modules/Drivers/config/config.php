<?php

use Modules\Drivers\Engines\AdGuard\AdGuardDriver;
use Modules\Drivers\Engines\Bind9\Bind9Driver;
use Modules\Drivers\Engines\GenericRfc\GenericRfcDriver;
use Modules\Drivers\Engines\MagicDns\MagicDnsDriver;
use Modules\Drivers\Engines\PiHole\PiHoleDriver;
use Modules\Drivers\Engines\PowerDnsAuth\PowerDnsAuthDriver;
use Modules\Drivers\Engines\PowerDnsRecursor\PowerDnsRecursorDriver;
use Modules\Drivers\Engines\Unbound\UnboundDriver;

return [
    'name' => 'Drivers',

    /*
     * Engine registry (docs/13 §1): driver_type => engine class (null = listed in the catalog as "not available yet").
     * Adding an engine = its directory under app/Engines/<Name>/ + the class here. Order = order of the Tela 4 cards.
     */
    'engines' => [
        'magic-dns' => MagicDnsDriver::class,
        'bind9' => Bind9Driver::class,
        'powerdns-auth' => PowerDnsAuthDriver::class,
        'powerdns-recursor' => PowerDnsRecursorDriver::class,
        'adguard' => AdGuardDriver::class,
        'pihole' => PiHoleDriver::class,
        'unbound' => UnboundDriver::class,
        'generic-rfc' => GenericRfcDriver::class,
    ],

    // HTTP engines: connect + response timeout in seconds (docs/13 §2).
    'http_timeout' => 5,
];
