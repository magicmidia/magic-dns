<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Modules\Drivers\Engines\PowerDnsRecursor\PowerDnsRecursorDriver;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\RpzPlan;

// The assertions match the English messages; the app locale defaults to pt_BR.
beforeEach(fn () => app()->setLocale('en'));

function rpzBundle(int $revision = 4): array
{
    return [
        'revision' => $revision,
        'global_rules' => [['action' => 'deny', 'type' => 'regex', 'pattern' => '^ads\d+\.']],
        'policies' => [
            ['name' => 'Default', 'cidrs' => [], 'macs' => [], 'client_ids' => [], 'block_mode' => 'refused', 'rules' => []],
            ['name' => 'Kids', 'cidrs' => ['192.0.2.0/24'], 'macs' => [], 'client_ids' => [], 'block_mode' => 'nxdomain', 'rules' => []],
        ],
        'rpz_export' => ['zone' => 'rpz.magicdns.', 'tsig' => ['name' => 'rpz-magicdns.', 'algorithm' => 'hmac-sha256', 'secret' => 'c2VjcmV0LXZhbHVlLW5ldmVyLXNob3du'],
            'allow' => ['192.0.2.10/32'], 'also_notify' => ['192.0.2.10:53']],
    ];
}

function rpzRecursor(string $mode = 'managed'): PowerDnsRecursorDriver
{
    return new PowerDnsRecursorDriver(new DriverConnection('powerdns-recursor', 'n1', 'http://rec.test:8082', [
        'api_key' => 'k', 'rpz_source_node' => '192.0.2.53', 'rpz_mode' => $mode,
    ]));
}

it('warns about what RPZ cannot carry', function () {
    expect(RpzPlan::warnings(rpzBundle()['policies'], rpzBundle()['global_rules']))->toHaveCount(3)
        ->and(implode(' ', RpzPlan::warnings(rpzBundle()['policies'], rpzBundle()['global_rules'])))->toContain('Kids', 'REFUSED', '1 regex');
});

it('finds the response-policy statement of the RPZ zone', function () {
    expect(RpzPlan::bindCitesZone("options {\n\tresponse-policy {\n\t\tzone \"rpz.magicdns\";\n\t};\n};", 'rpz.magicdns.'))->toBeTrue()
        ->and(RpzPlan::bindCitesZone('options { recursion yes; };', 'rpz.magicdns.'))->toBeFalse();
});

it('tells the recursor operator the Lua line without the secret', function () {
    Http::fake(['http://rec.test:8082/api/v1/servers/localhost/rpzstatistics' => Http::response([])]);

    $result = rpzRecursor()->syncFilterPolicies(rpzBundle());

    expect($result->ok)->toBeTrue()
        ->and($result->message)->toContain('rpzPrimary({"192.0.2.53"}, "rpz.magicdns."')
        ->not->toContain('c2VjcmV0LXZhbHVlLW5ldmVyLXNob3du');
});

it('reports a recursor that lags behind the bundle revision', function () {
    Http::fake(['http://rec.test:8082/api/v1/servers/localhost/rpzstatistics' => Http::response(['rpz.magicdns.' => ['serial' => 3]])]);

    expect(rpzRecursor('existing_lua')->syncFilterPolicies(rpzBundle(4))->message)->toContain('serial 3')
        ->and(rpzRecursor('disabled')->capabilities()->filtering())->toBeFalse()
        ->and(rpzRecursor()->capabilities()->filtering())->toBeTrue();
});
