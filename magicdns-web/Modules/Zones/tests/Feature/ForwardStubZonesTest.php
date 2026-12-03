<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Role;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\DestinationValidator;

function destinationsValid(ZoneType $type, string $entry): bool
{
    try {
        app(DestinationValidator::class)->validate($type, [$entry], 'forwarders');

        return true;
    } catch (ValidationException) {
        return false;
    }
}

it('accepts every docs/09 destination format for forward zones', function (string $entry) {
    expect(destinationsValid(ZoneType::Forward, $entry))->toBeTrue();
})->with([
    '192.0.2.53', '192.0.2.53:5353', '2001:db8::53', '[2001:db8::53]:5353',
    'tcp://192.0.2.53', 'tcp://192.0.2.53:5353', 'tls://1.1.1.1@cloudflare-dns.com', 'tls://[2001:db8::1]:8853@dns.example',
    'https://dns.example/dns-query',
]);

it('rejects malformed forward destinations', function (string $entry) {
    expect(destinationsValid(ZoneType::Forward, $entry))->toBeFalse();
})->with([
    '', '300.1.1.1', '192.0.2.53:0', '192.0.2.53:70000', '2001:db8::zz', '[192.0.2.53]:53', 'dns.example',
    'tcp://dns.example', 'tls://1.1.1.1', 'tls://1.1.1.1@bad_host', 'tls://1.1.1.1@', 'http://dns.example/dns-query',
    'https://', 'udp://192.0.2.53',
]);

it('limits stub zones to IP and IP:port', function () {
    expect(destinationsValid(ZoneType::Stub, '192.0.2.53:5353'))->toBeTrue()
        ->and(destinationsValid(ZoneType::Stub, '[2001:db8::53]:53'))->toBeTrue()
        ->and(destinationsValid(ZoneType::Stub, 'tls://1.1.1.1@cloudflare-dns.com'))->toBeFalse()
        ->and(destinationsValid(ZoneType::Stub, 'https://dns.example/dns-query'))->toBeFalse()
        ->and(destinationsValid(ZoneType::Stub, 'tcp://192.0.2.53'))->toBeFalse();
});

it('requires 1 to 8 destinations and reports the failing entry', function () {
    $validator = app(DestinationValidator::class);

    expect(fn () => $validator->validate(ZoneType::Forward, [], 'forwarders'))->toThrow(ValidationException::class)
        ->and(fn () => $validator->validate(ZoneType::Forward, array_fill(0, 9, '192.0.2.1'), 'forwarders'))->toThrow(ValidationException::class)
        ->and($validator->validate(ZoneType::Forward, ['TLS://1.1.1.1@cloudflare-dns.com'], 'forwarders'))->toBe(['tls://1.1.1.1@cloudflare-dns.com'])
        ->and(fn () => $validator->validate(ZoneType::Forward, ['192.0.2.1', 'nope'], 'forwarders'))
        ->toThrow(fn (ValidationException $e) => expect(array_keys($e->errors()))->toBe(['forwarders.1']));
});

it('creates a forward zone via the web without apex NS and publishes type + forwarders', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.internal', 'type' => 'forward', 'forwarders' => [' 192.0.2.53 ', 'tls://1.1.1.1@cloudflare-dns.com'],
    ])->assertSessionHasNoErrors();

    $zone = Zone::query()->sole();
    $snapshot = json_decode(DB::selectOne('SELECT snapshot FROM gw_v1_zone_snapshot WHERE zone_id = ?', [$zone->id])->snapshot, true);

    expect($zone->type)->toBe(ZoneType::Forward)
        ->and($zone->records()->count())->toBe(0)
        ->and($zone->soa_primary_ns)->toBe('localhost.')
        ->and($snapshot['type'])->toBe('forward')
        ->and($snapshot['forwarders'])->toBe(['192.0.2.53', 'tls://1.1.1.1@cloudflare-dns.com'])
        ->and($snapshot['records'])->toBe([])
        ->and($snapshot['soa']['admin_email'])->toBe('hostmaster@localhost');

    $this->put("/zones/{$zone->id}/destinations", ['forwarders' => ['192.0.2.54']])->assertSessionHasNoErrors();
    expect($zone->revisions()->latest('serial')->first()->snapshot['forwarders'])->toBe(['192.0.2.54'])
        ->and($zone->revisions()->count())->toBe(2);

    $this->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertSessionHasErrors('type');
    expect($zone->records()->count())->toBe(0);

    $this->put("/zones/{$zone->id}/soa", [
        'soa_primary_ns' => 'ns1.corp.internal', 'soa_admin_email' => 'h@corp.internal',
        'soa_refresh' => 3600, 'soa_retry' => 600, 'soa_expire' => 86400, 'soa_minimum' => 300,
    ])->assertSessionHasErrors('soa_primary_ns');
});

it('creates forward and stub zones via the API and rejects records on them', function () {
    $api = apiAs(userWithRole(Role::Operator), ['zones:read', 'zones:write', 'records:write']);

    $zone = $api->postJson('/api/v1/zones', ['name' => 'corp.internal', 'type' => 'forward', 'forwarders' => ['https://dns.example/dns-query']])
        ->assertCreated()
        ->assertJsonPath('data.type', 'forward')
        ->assertJsonPath('data.records_count', 0)
        ->assertJsonPath('data.forwarders', ['https://dns.example/dns-query'])
        ->json('data');

    $api->postJson("/api/v1/zones/{$zone['id']}/records", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])
        ->assertUnprocessable()->assertJsonValidationErrors('type');

    $api->postJson('/api/v1/zones', ['name' => 'team.internal', 'type' => 'stub', 'masters' => ['tls://1.1.1.1@cloudflare-dns.com']])
        ->assertUnprocessable()->assertJsonValidationErrors('masters.0');
    $api->postJson('/api/v1/zones', ['name' => 'team.internal', 'type' => 'stub', 'masters' => ['192.0.2.10:53']])
        ->assertCreated()->assertJsonPath('data.forwarders', ['192.0.2.10:53']);
    $api->postJson('/api/v1/zones', ['name' => 'x.internal', 'type' => 'master', 'masters' => ['192.0.2.10']])
        ->assertUnprocessable()->assertJsonValidationErrors('transfer_allow');

    $snapshot = Zone::query()->where('name', 'team.internal.')->sole()->revisions()->sole()->snapshot;
    expect([$snapshot['type'], $snapshot['forwarders']])->toBe(['stub', ['192.0.2.10:53']]);
});
