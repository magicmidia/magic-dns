<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Zones\Models\Zone;

const ZONE_BODY = ['name' => 'Corp.Test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'];

it('requires a token, the token ability and the user permission', function () {
    $this->postJson('/api/v1/zones', ZONE_BODY)->assertUnauthorized();
    $this->post('/api/v1/zones', ZONE_BODY)->assertUnauthorized()->assertJsonStructure(['message']);

    apiAs(userWithRole(Role::Admin), ['zones:read'])->postJson('/api/v1/zones', ZONE_BODY)->assertForbidden();
    apiAs(userWithRole(Role::Viewer), ['zones:read', 'zones:write'])->postJson('/api/v1/zones', ZONE_BODY)->assertForbidden();

    expect(Zone::query()->count())->toBe(0);
});

it('creates a zone and manages records through the same validation as the UI', function () {
    $api = apiAs(userWithRole(Role::Operator), ['zones:read', 'zones:write', 'records:write']);

    $zone = $api->postJson('/api/v1/zones', ZONE_BODY)->assertCreated()
        ->assertJsonPath('data.name', 'corp.test.')
        ->assertJsonPath('data.records_count', 1)
        ->assertJsonPath('data.soa.primary_ns', 'ns1.corp.test.')
        ->json('data');
    $api->postJson('/api/v1/zones', ZONE_BODY)->assertUnprocessable()->assertJsonValidationErrors('name');

    $records = "/api/v1/zones/{$zone['id']}/records";
    $api->postJson($records, ['type' => 'AAAA', 'name' => 'api', 'content' => '2001:db8::zz'])
        ->assertUnprocessable()->assertJsonValidationErrors('content');

    $record = $api->postJson($records, ['type' => 'AAAA', 'name' => 'api', 'content' => '2001:0DB8::0010'])->assertCreated()
        ->assertExactJson(['data' => [
            'id' => Zone::query()->sole()->records()->where('type', 'AAAA')->sole()->id,
            'name' => 'api.corp.test.', 'type' => 'AAAA', 'content' => '2001:db8::10', 'ttl' => 300,
            'priority' => null, 'disabled' => false, 'comment' => null,
        ]])->json('data');

    $api->putJson("{$records}/{$record['id']}", ['type' => 'AAAA', 'name' => 'api', 'content' => '2001:db8::11', 'ttl' => 60])
        ->assertOk()->assertJsonPath('data.ttl', 60);
    $api->getJson("{$records}?filter[type]=AAAA")->assertOk()->assertJsonCount(1, 'data');
    $api->getJson("/api/v1/zones/{$zone['id']}/revisions")->assertOk()->assertJsonCount(3, 'data')
        ->assertJsonStructure(['data' => [['serial', 'diff_summary', 'created_at']]]);

    $api->deleteJson("{$records}/{$record['id']}")->assertNoContent();
    $api->deleteJson("/api/v1/zones/{$zone['id']}")->assertNoContent();
    expect(Zone::query()->count())->toBe(0);
});

it('finds zones by ULID or name and scopes records to their zone', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    $id = $api->postJson('/api/v1/zones', ZONE_BODY)->assertCreated()->json('data.id');
    $otherNs = $api->postJson('/api/v1/zones', [...ZONE_BODY, 'name' => 'other.test'])->json('data.id');
    $otherRecord = Zone::query()->findOrFail($otherNs)->records()->sole()->id;

    $api->getJson('/api/v1/zones/CORP.test')->assertOk()->assertJsonPath('data.id', $id);
    $api->getJson('/api/v1/zones/corp.test.')->assertOk()->assertJsonPath('data.id', $id);
    $api->getJson('/api/v1/zones/'.strtoupper($id))->assertOk()->assertJsonPath('data.name', 'corp.test.');
    $api->getJson('/api/v1/zones/missing.test')->assertNotFound();
    $api->deleteJson("/api/v1/zones/corp.test/records/{$otherRecord}")->assertNotFound();

    $api->getJson('/api/v1/zones?filter[name]=corp&per_page=1')->assertOk()
        ->assertJsonCount(1, 'data')->assertJsonPath('meta.total', 1);
    $api->getJson('/api/v1/zones?per_page=500')->assertUnprocessable()->assertJsonValidationErrors('per_page');
});
