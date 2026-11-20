<?php

use Modules\Drivers\Engines\MagicDns\MagicDnsDriver;
use Modules\Drivers\Engines\PowerDnsAuth\PowerDnsAuthDriver;
use Modules\Drivers\Engines\PowerDnsRecursor\PowerDnsRecursorDriver;

return [
    'name' => 'Drivers',

    /*
     * Engine registry (docs/13 §1): driver_type => engine class (null = listed in the catalog as "not available yet").
     * Adding an engine = its directory under app/Engines/<Name>/ + the class here. Order = order of the Tela 4 cards.
     */
    'engines' => [
        'magic-dns' => MagicDnsDriver::class,
        'bind9' => null,
        'powerdns-auth' => PowerDnsAuthDriver::class,
        'powerdns-recursor' => PowerDnsRecursorDriver::class,
        'adguard' => null,
        'pihole' => null,
    ],

    // HTTP engines: connect + response timeout in seconds (docs/13 §2).
    'http_timeout' => 5,
];
