<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Models\Zone;

const HISTORY_ZONE = ['name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test'];

it('diffs two revisions and rolls back by publishing a new revision with the old records and settings', function () {
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'records:write']);
    $zoneId = $api->postJson('/api/v1/zones', HISTORY_ZONE)->json('data.id');
    $records = "/api/v1/zones/{$zoneId}/records";
    $www = $api->postJson($records, ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->json('data.id');
    $api->postJson($records, ['type' => 'TXT', 'name' => '@', 'content' => 'v=spf1 -all']);
    $old = Zone::query()->findOrFail($zoneId)->serial;

    $api->putJson("{$records}/{$www}", ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.2', 'ttl' => 60]);
    $api->postJson($records, ['type' => 'MX', 'name' => '@', 'content' => 'mail.corp.test', 'priority' => 10]);
    $zone = Zone::query()->findOrFail($zoneId);
    $zone->update(['soa_refresh' => 7200]);
    app(PublishZoneAction::class)->handle($zone);

    // What restoring $old changes in the current zone.
    $api->getJson("/api/v1/zones/{$zoneId}/revisions/{$old}/diff")->assertOk()
        ->assertJsonPath('data.serial', $old)
        ->assertJsonPath('data.added', [])
        ->assertJsonPath('data.removed', [['name' => 'corp.test.', 'type' => 'MX', 'content' => 'mail.corp.test.', 'ttl' => 300, 'priority' => 10]])
        ->assertJsonPath('data.changed', [[
            'name' => 'www.corp.test.', 'type' => 'A',
            'from' => ['content' => '192.0.2.2', 'ttl' => 60, 'priority' => null],
            'to' => ['content' => '192.0.2.1', 'ttl' => 300, 'priority' => null],
        ]])
        ->assertJsonPath('data.soa', [['field' => 'refresh', 'from' => 7200, 'to' => 3600]]);

    $current = $zone->fresh()->serial;
    $api->postJson("/api/v1/zones/{$zoneId}/rollback", ['serial' => $old])->assertOk()
        ->assertJsonPath('data.restored_from', $old)
        ->assertJsonPath('data.serial', fn (int $serial) => $serial > $current);

    $zone = $zone->fresh();
    $latest = $zone->revisions()->latest('serial')->firstOrFail();
    expect($zone->soa_refresh)->toBe(3600)
        ->and(collect($latest->snapshot['records'])->map(fn (array $r) => "{$r['type']} {$r['content']}")->sort()->values()->all())
        ->toBe(['A 192.0.2.1', 'NS ns1.corp.test.', 'TXT v=spf1 -all'])
        ->and($zone->revisions()->where('serial', $old)->exists())->toBeTrue();

    $api->postJson("/api/v1/zones/{$zoneId}/rollback", ['serial' => 1])->assertUnprocessable()->assertJsonValidationErrors('serial');
});

it('refuses a rollback that would bring an ALIAS back into a signed zone', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', HISTORY_ZONE);
    $zone = Zone::query()->sole();
    $this->post("/zones/{$zone->id}/records", ['type' => 'ALIAS', 'name' => 'cdn', 'content' => 'lb.cdn.example']);
    $withAlias = $zone->fresh()->serial;
    $zone->records()->where('type', 'ALIAS')->delete();
    $this->post("/zones/{$zone->id}/dnssec", ['enabled' => true])->assertSessionHasNoErrors();

    $this->post("/zones/{$zone->id}/rollback", ['serial' => $withAlias])->assertSessionHasErrors('serial');
    expect($zone->records()->where('type', 'ALIAS')->exists())->toBeFalse();
});
