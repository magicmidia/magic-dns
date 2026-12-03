<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Core\Support\Secrets;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;

function snapshotOf(Zone $zone): array
{
    return json_decode(DB::selectOne('SELECT snapshot FROM gw_v1_zone_snapshot WHERE zone_id = ?', [$zone->id])->snapshot, true);
}

it('creates TSIG keys with a one-time secret kept only in the KEK envelope', function () {
    $this->actingAs(userWithRole(Role::Admin));

    $this->post('/security/tsig-keys', ['name' => 'Transfer.Corp.Test', 'algorithm' => 'hmac-sha512'])
        ->assertSessionHasNoErrors()
        ->assertInertiaFlash('tsigSecret.name', 'transfer.corp.test.');
    $key = TsigKey::query()->sole();
    $row = DB::selectOne('SELECT * FROM gw_v1_tsig_keys');

    expect(strlen(Secrets::decrypt($row->secret, 'tsig:'.$key->id)))->toBe(32)
        ->and([$row->key_id, $row->name, $row->algorithm])->toBe([$key->id, 'transfer.corp.test.', 'hmac-sha512'])
        ->and($key->toArray())->not->toHaveKey('secret');

    $given = base64_encode(random_bytes(20));
    $this->post('/security/tsig-keys', ['name' => 'b.corp.test', 'secret' => $given])->assertSessionHasNoErrors();
    expect(Secrets::decrypt(TsigKey::query()->where('name', 'b.corp.test.')->value('secret'), 'tsig:'.TsigKey::query()->where('name', 'b.corp.test.')->value('id')))
        ->toBe(base64_decode($given));

    $this->post('/security/tsig-keys', ['name' => 'b.corp.test'])->assertSessionHasErrors('name');
    $this->post('/security/tsig-keys', ['name' => 'c.corp.test', 'secret' => 'c2hvcnQ='])->assertSessionHasErrors('secret');
    $this->post('/security/tsig-keys', ['name' => 'bad name'])->assertSessionHasErrors('name');

    $this->actingAs(userWithRole(Role::Operator))->get('/security/tsig-keys')->assertForbidden();
});

it('publishes transfer settings of native zones and refuses deleting a key in use', function () {
    $this->actingAs(userWithRole(Role::Admin));
    $this->post('/zones', ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'h@corp.test'])->assertSessionHasNoErrors();
    $this->post('/security/tsig-keys', ['name' => 'xfr.corp.test'])->assertSessionHasNoErrors();
    $zone = Zone::query()->sole();
    $key = TsigKey::query()->sole();

    $this->put("/zones/{$zone->id}/transfer", ['transfer_allow' => ['300.1.1.1/8'], 'also_notify' => ['nope']])
        ->assertSessionHasErrors(['transfer_allow.0', 'also_notify.0']);
    $this->put("/zones/{$zone->id}/transfer", [
        'transfer_allow' => ['192.0.2.7/24', '2001:db8::1'], 'also_notify' => ['192.0.2.53', '[2001:db8::53]:5353'], 'tsig_key_id' => $key->id,
    ])->assertSessionHasNoErrors();

    expect(snapshotOf($zone)['transfer'])->toEqual([
        'allow' => ['192.0.2.0/24', '2001:db8::1/128'], 'also_notify' => ['192.0.2.53', '[2001:db8::53]:5353'], 'tsig_key' => 'xfr.corp.test.',
        'allow_inherited' => false,
    ]);

    $this->delete("/security/tsig-keys/{$key->id}")->assertSessionHasErrors('key');
    $this->put("/zones/{$zone->id}/transfer", ['transfer_allow' => [], 'tsig_key_id' => null])->assertSessionHasNoErrors();
    $this->delete("/security/tsig-keys/{$key->id}")->assertSessionHasNoErrors();
    expect(TsigKey::query()->count())->toBe(0);
});

it('creates slave zones with masters and TSIG, without records', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/security/tsig-keys', ['name' => 'pull.corp.test'])->assertSessionHasNoErrors();
    $key = TsigKey::query()->sole();
    $api = apiAs(userWithRole(Role::Operator), ['zones:read', 'zones:write', 'records:write']);

    $api->postJson('/api/v1/zones', ['name' => 'partner.test', 'type' => 'slave', 'masters' => ['quic://1.1.1.1@dns.example']])
        ->assertUnprocessable()->assertJsonValidationErrors('masters.0');
    $api->postJson('/api/v1/zones', ['name' => 'partner.test', 'type' => 'slave', 'masters' => ['192.0.2.10'], 'tsig_key_id' => '01jzzzzzzzzzzzzzzzzzzzzzzz'])
        ->assertUnprocessable()->assertJsonValidationErrors('tsig_key_id');
    $api->postJson('/api/v1/zones', ['name' => 'partner.test', 'type' => 'slave', 'masters' => ['192.0.2.10', '[2001:db8::10]:53'], 'tsig_key_id' => $key->id])
        ->assertCreated()
        ->assertJsonPath('data.type', 'slave')
        ->assertJsonPath('data.forwarders', ['192.0.2.10', '[2001:db8::10]:53'])
        ->assertJsonPath('data.tsig_key_id', $key->id);

    $zone = Zone::query()->sole();
    $snapshot = snapshotOf($zone);
    expect([$snapshot['type'], $snapshot['forwarders'], $snapshot['tsig_key'], $snapshot['records']])
        ->toBe(['slave', ['192.0.2.10', '[2001:db8::10]:53'], 'pull.corp.test.', []])
        ->and($snapshot)->not->toHaveKey('transfer');

    $api->postJson('/api/v1/zones/partner.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertUnprocessable();
    $api->putJson('/api/v1/zones/partner.test/transfer', ['tsig_key_id' => null])->assertOk()->assertJsonPath('data.tsig_key_id', null);
    expect(snapshotOf($zone)['tsig_key'])->toBeNull();
});

it('manages TSIG keys through the API with security abilities', function () {
    $api = apiAs(userWithRole(Role::Admin), ['security:read', 'security:write']);

    $created = $api->postJson('/api/v1/tsig-keys', ['name' => 'api.corp.test'])->assertCreated()->json('data');
    expect(strlen((string) base64_decode($created['secret'], true)))->toBe(32)
        ->and($created['name'])->toBe('api.corp.test.');

    $api->getJson('/api/v1/tsig-keys')->assertOk()->assertJsonCount(1, 'data')->assertJsonMissingPath('data.0.secret');
    $api->deleteJson("/api/v1/tsig-keys/{$created['id']}")->assertNoContent();

    apiAs(userWithRole(Role::Operator), ['security:read'])->getJson('/api/v1/tsig-keys')->assertForbidden();
});
