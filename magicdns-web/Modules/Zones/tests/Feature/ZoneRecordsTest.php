<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Zones\Models\Zone;

function createZone(): Zone
{
    test()->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'Example.COM',
        'soa_primary_ns' => 'ns1.example.com',
        'soa_admin_email' => 'hostmaster@example.com',
    ])->assertSessionHasNoErrors();

    return Zone::query()->sole();
}

it('creates a zone with a YYYYMMDDnn serial, an apex NS and an initial revision', function () {
    $zone = createZone();
    $ns = $zone->records()->sole();

    expect($zone->name)->toBe('example.com.')
        ->and($zone->serial)->toBe((int) now()->format('Ymd') * 100)
        ->and($zone->revisions()->count())->toBe(1)
        ->and([$ns->name, $ns->type->value, $ns->content])->toBe(['example.com.', 'NS', 'ns1.example.com.']);
});

it('updates the SOA and publishes a new serial', function () {
    $zone = createZone();

    $this->put("/zones/{$zone->id}/soa", [
        'soa_primary_ns' => 'ns2.example.com', 'soa_admin_email' => 'dns@example.com',
        'soa_refresh' => 7200, 'soa_retry' => 900, 'soa_expire' => 604800, 'soa_minimum' => 3600,
    ])->assertSessionHasNoErrors();

    $zone->refresh();
    expect($zone->soa_primary_ns)->toBe('ns2.example.com.')
        ->and($zone->soa_minimum)->toBe(3600)
        ->and($zone->revisions()->latest('serial')->first()?->snapshot['soa']['refresh'])->toBe(7200);
});

it('normalizes AAAA, publishes a new serial and records the diff', function () {
    $zone = createZone();

    $this->post("/zones/{$zone->id}/records", [
        'type' => 'AAAA', 'name' => 'api', 'content' => '2001:0DB8:0000::0010', 'ttl' => 300,
    ])->assertSessionHasNoErrors();

    $zone->refresh();
    $record = $zone->records()->where('type', 'AAAA')->sole();
    $revision = $zone->revisions()->latest('serial')->first();

    expect($record->name)->toBe('api.example.com.')
        ->and($record->content)->toBe('2001:db8::10')
        ->and($zone->serial)->toBe((int) now()->format('Ymd') * 100 + 1)
        ->and($revision->diff_summary)->toBe(['added' => 1, 'removed' => 0]);
});

it('rejects invalid content, apex CNAME and CNAME conflicts', function () {
    $zone = createZone();
    $url = "/zones/{$zone->id}/records";

    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '300.1.1.1'])->assertSessionHasErrors('content');
    $this->post($url, ['type' => 'CNAME', 'name' => '@', 'content' => 'other.net'])->assertSessionHasErrors('name');
    $this->post($url, ['type' => 'MX', 'name' => '@', 'content' => 'mail.example.com'])->assertSessionHasErrors('priority');
    $this->post($url, ['type' => 'A', 'name' => 'www.other.net.', 'content' => '192.0.2.1'])->assertSessionHasErrors('name');

    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertSessionHasNoErrors();
    $this->post($url, ['type' => 'CNAME', 'name' => 'www', 'content' => 'cdn.example.net'])->assertSessionHasErrors('name');

    expect($zone->records()->count())->toBe(2); // apex NS + www A
});

it('keeps RRsets consistent: no duplicates and a single TTL (RFC 2181 §5)', function () {
    $zone = createZone();
    $url = "/zones/{$zone->id}/records";

    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ttl' => 300])->assertSessionHasNoErrors();
    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1', 'ttl' => 300])->assertSessionHasErrors('content');
    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.2', 'ttl' => 60])->assertSessionHasErrors('ttl');
    $this->post($url, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.2', 'ttl' => 300])->assertSessionHasNoErrors();
});

it('lets viewers read zones but not change records', function () {
    $zone = createZone();
    $viewer = userWithRole(Role::Viewer);

    $this->actingAs($viewer)->get("/zones/{$zone->id}")->assertOk();
    $this->actingAs($viewer)
        ->post("/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'x', 'content' => '192.0.2.1'])
        ->assertForbidden();
});

it('redirects guests to login', function () {
    $this->get('/zones')->assertRedirect('/login');
});
