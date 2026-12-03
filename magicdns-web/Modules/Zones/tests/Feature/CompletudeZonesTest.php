<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Modules\Core\Enums\Role;
use Modules\Core\Settings\SecuritySettings;
use Modules\Nodes\Actions\RecordHeartbeatAction;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Zones\Actions\ApplyDynamicUpdateAction;
use Modules\Zones\Actions\CompileCatalogZoneAction;
use Modules\Zones\Events\ZoneUpdatedEvent;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\TransferSettings;

/**
 * docs/16 C1, C2, C3, C4, C7 and the zone parts of C16.
 */
function completudeZone(string $name, array $extra = []): Zone
{
    $id = apiAs(userWithRole(Role::Admin), ['zones:write'])->postJson('/api/v1/zones', [
        'name' => $name, 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test', ...$extra,
    ])->assertCreated()->json('data.id');

    return Zone::query()->findOrFail($id);
}

function completudeKey(string $name = 'ddns.corp.test.'): TsigKey
{
    return TsigKey::query()->create(['name' => $name, 'algorithm' => 'hmac-sha256', 'secret' => 'x']);
}

it('normalizes master to a native zone with transfer and filters it (C1)', function () {
    completudeZone('plain.test');
    // apiAs() replaces the acting token: the helper above must run first.
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write']);
    $body = ['name' => 'm.test', 'type' => 'master', 'soa_primary_ns' => 'ns1.m.test', 'soa_admin_email' => 'h@m.test'];

    $api->postJson('/api/v1/zones', $body)->assertUnprocessable()->assertJsonValidationErrors('transfer_allow');
    $api->postJson('/api/v1/zones', [...$body, 'transfer_allow' => ['192.0.2.0/24']])->assertCreated()
        ->assertJsonPath('data.type', 'native')->assertJsonPath('data.transfer_enabled', true)
        ->assertJsonPath('data.transfer.allow', ['192.0.2.0/24']);

    expect($api->getJson('/api/v1/zones?filter[type]=master')->json('data.*.name'))->toBe(['m.test.'])
        ->and($api->getJson('/api/v1/zones?filter[type]=native')->json('data.*.name'))->toBe(['m.test.', 'plain.test.']);
});

it('binds zones to clusters, delivers only to target nodes and announces removed clusters (C2)', function () {
    $edge = Cluster::query()->create(['name' => 'edge']);
    $core = Cluster::query()->create(['name' => 'core']);
    $edgeNode = Node::query()->create(['name' => 'ns1.edge', 'role' => 'secondary', 'cluster_id' => $edge->id]);
    $coreNode = Node::query()->create(['name' => 'ns1.core', 'role' => 'secondary', 'cluster_id' => $core->id]);
    $loneNode = Node::query()->create(['name' => 'ns1.lone', 'role' => 'secondary']);
    $zone = completudeZone('restricted.test', ['cluster_ids' => [$edge->id]]);
    $open = completudeZone('open.test');

    app(RecordHeartbeatAction::class)->handle($coreNode, '1', []);
    app(RecordHeartbeatAction::class)->handle($edgeNode, '1', []);
    app(RecordHeartbeatAction::class)->handle($loneNode, '1', []);
    expect(NodeZoneSync::query()->where('node_id', $coreNode->id)->pluck('zone_id')->all())->toBe([$open->id])
        ->and(NodeZoneSync::query()->where('node_id', $edgeNode->id)->count())->toBe(2)
        // A node without cluster still receives every unrestricted zone.
        ->and(NodeZoneSync::query()->where('node_id', $loneNode->id)->pluck('zone_id')->all())->toBe([$open->id]);

    // Widening to every cluster, then shrinking to core: edge loses the zone, its sync row goes away.
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write', 'nodes:write']);
    $api->putJson("/api/v1/zones/{$zone->id}", ['cluster_ids' => []])->assertOk()->assertJsonPath('data.cluster_ids', []);
    app(RecordHeartbeatAction::class)->handle($loneNode, '1', []);
    expect(NodeZoneSync::query()->where('node_id', $loneNode->id)->where('zone_id', $zone->id)->exists())->toBeTrue();
    Event::fake([ZoneUpdatedEvent::class]);
    $serial = $zone->refresh()->serial;
    $api->putJson("/api/v1/zones/{$zone->id}", ['cluster_ids' => [$core->id], 'soa_refresh' => 7200])->assertOk()
        ->assertJsonPath('data.cluster_ids', [$core->id])->assertJsonPath('data.soa.refresh', 7200);

    expect($zone->revisions()->where('serial', '>', $serial)->count())->toBe(1)
        ->and(NodeZoneSync::query()->where('node_id', $edgeNode->id)->where('zone_id', $zone->id)->exists())->toBeFalse()
        ->and(NodeZoneSync::query()->where('node_id', $loneNode->id)->where('zone_id', $zone->id)->exists())->toBeFalse();
    Event::assertDispatched(ZoneUpdatedEvent::class, fn (ZoneUpdatedEvent $e): bool => $e->removedClusters === [$edge->id]);

    $api->deleteJson("/api/v1/clusters/{$core->id}")->assertUnprocessable()->assertJsonValidationErrors('cluster');
    $api->putJson("/api/v1/zones/{$zone->id}", ['cluster_ids' => ['01JZZZZZZZZZZZZZZZZZZZZZZZ']])->assertUnprocessable()->assertJsonValidationErrors('cluster_ids.0');
});

it('refuses restricting a zone away from a linked external node (C2)', function () {
    $edge = Cluster::query()->create(['name' => 'edge']);
    $core = Cluster::query()->create(['name' => 'core']);
    $zone = completudeZone('linked.test');
    $bind = Node::query()->create(['name' => 'bind1', 'role' => 'secondary', 'driver_type' => 'bind9', 'cluster_id' => $edge->id]);
    NodeZoneSync::query()->create(['node_id' => $bind->id, 'zone_id' => $zone->id, 'status' => 'synced']);

    apiAs(userWithRole(Role::Admin), ['zones:write'])->putJson("/api/v1/zones/{$zone->id}", ['cluster_ids' => [$core->id]])
        ->assertUnprocessable()->assertJsonValidationErrors('cluster_ids');
});

it('serves the clusters API with CRUD (C2)', function () {
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);
    $id = $api->postJson('/api/v1/clusters', ['name' => 'edge', 'default_ttl' => 60])->assertCreated()->json('data.id');

    $api->getJson('/api/v1/clusters')->assertOk()->assertJsonPath('data.0.name', 'edge');
    $api->putJson("/api/v1/clusters/{$id}", ['name' => 'edge-2'])->assertOk()->assertJsonPath('data.name', 'edge-2');
    $api->getJson("/api/v1/clusters/{$id}")->assertOk()->assertJsonPath('data.default_ttl', 60);
    $api->deleteJson("/api/v1/clusters/{$id}")->assertNoContent();
    apiAs(userWithRole(Role::Viewer), ['nodes:read', 'nodes:write'])->postJson('/api/v1/clusters', ['name' => 'x'])->assertForbidden();
});

it('applies RFC 2136 prerequisites and operations in one revision (C3)', function () {
    $zone = completudeZone('dyn.test');
    $key = completudeKey();
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write']);
    $api->putJson("/api/v1/zones/{$zone->id}/update-grants", ['grants' => [['tsig_key' => 'ddns.corp.test', 'name_suffix' => 'hosts']]])
        ->assertOk()->assertJsonPath('data.0.types', ['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'SRV']);
    $apply = fn (array $prereqs, array $ops) => app(ApplyDynamicUpdateAction::class)->handle($zone->refresh(), 'ddns.corp.test', 'n1', '192.0.2.9', $prereqs, $ops);
    $add = fn (string $name, string $type, string $content) => ['kind' => 'add', 'record' => ['name' => $name, 'type' => $type, 'content' => $content, 'ttl' => 60]];

    $serial = $zone->refresh()->serial;
    expect($apply([['kind' => 'name_not_in_use', 'name' => 'a.hosts.dyn.test']], [
        $add('a.hosts.dyn.test', 'A', '192.0.2.1'), $add('a.hosts.dyn.test', 'A', '192.0.2.2'), $add('a.hosts.dyn.test', 'TXT', 'hi'),
    ]))->toMatchArray(['rcode' => 'NOERROR'])
        ->and($zone->revisions()->where('serial', '>', $serial)->count())->toBe(1);

    // Prerequisites → RCODEs.
    expect($apply([['kind' => 'name_not_in_use', 'name' => 'a.hosts.dyn.test']], [])['rcode'])->toBe('YXDOMAIN')
        ->and($apply([['kind' => 'name_in_use', 'name' => 'b.hosts.dyn.test']], [])['rcode'])->toBe('NXDOMAIN')
        ->and($apply([['kind' => 'rrset_exists', 'name' => 'a.hosts.dyn.test', 'type' => 'AAAA']], [])['rcode'])->toBe('NXRRSET')
        ->and($apply([['kind' => 'rrset_absent', 'name' => 'a.hosts.dyn.test', 'type' => 'A']], [])['rcode'])->toBe('YXRRSET')
        ->and($apply([['kind' => 'rrset_exists_value', 'name' => 'a.hosts.dyn.test', 'type' => 'A', 'contents' => ['192.0.2.1']]], [])['rcode'])->toBe('NXRRSET')
        ->and($apply([['kind' => 'rrset_exists_value', 'name' => 'a.hosts.dyn.test', 'type' => 'A', 'contents' => ['192.0.2.2', '192.0.2.1']]], [])['rcode'])->toBe('NOERROR')
        ->and($apply([['kind' => 'name_in_use', 'name' => 'x.other.test']], [])['rcode'])->toBe('NOTZONE');

    // Operations: delete one RR, the RRset, the name; nothing to change = NOERROR with serial 0.
    expect($apply([], [['kind' => 'delete_rr', 'record' => ['name' => 'a.hosts.dyn.test', 'type' => 'A', 'content' => '192.0.2.1']]])['serial'])->toBeGreaterThan(0)
        ->and($apply([], [['kind' => 'delete_rrset', 'record' => ['name' => 'a.hosts.dyn.test', 'type' => 'TXT']]])['serial'])->toBeGreaterThan(0)
        ->and($apply([], [['kind' => 'delete_name', 'record' => ['name' => 'a.hosts.dyn.test']]])['serial'])->toBeGreaterThan(0)
        ->and($zone->records()->where('name', 'a.hosts.dyn.test.')->exists())->toBeFalse()
        ->and($apply([], [['kind' => 'delete_name', 'record' => ['name' => 'a.hosts.dyn.test']]]))->toMatchArray(['rcode' => 'NOERROR', 'serial' => 0]);

    // CNAME next to other data is ignored; a name outside the grant suffix or a refused RR rolls back everything.
    $apply([], [$add('c.hosts.dyn.test', 'A', '192.0.2.3')]);
    expect($apply([], [$add('c.hosts.dyn.test', 'CNAME', 'www.dyn.test.')]))->toMatchArray(['rcode' => 'NOERROR', 'serial' => 0])
        ->and($apply([], [$add('d.hosts.dyn.test', 'A', '192.0.2.4'), $add('www.dyn.test', 'A', '192.0.2.5')])['rcode'])->toBe('REFUSED')
        ->and($apply([], [$add('d.hosts.dyn.test', 'A', '192.0.2.4'), $add('d.hosts.dyn.test', 'A', 'not-an-ip')])['rcode'])->toBe('REFUSED')
        ->and($zone->records()->where('name', 'd.hosts.dyn.test.')->exists())->toBeFalse();

    // Grant removed or general switch off → REFUSED.
    app(SecuritySettings::class)->fill(['dynamic_update_enabled' => false])->save();
    expect($apply([], [$add('e.hosts.dyn.test', 'A', '192.0.2.6')])['rcode'])->toBe('REFUSED');
    app(SecuritySettings::class)->fill(['dynamic_update_enabled' => true])->save();
    $api->putJson("/api/v1/zones/{$zone->id}/update-grants", ['grants' => []])->assertOk()->assertJsonPath('data', []);
    expect($apply([], [$add('e.hosts.dyn.test', 'A', '192.0.2.6')])['rcode'])->toBe('REFUSED');
    $api->deleteJson("/api/v1/tsig-keys/{$key->id}");
});

it('exposes the forwarded UPDATE on the signed internal route (C3)', function () {
    config(['services.magicdns_internal.secret' => 'test-secret-test-secret-test-secret!!']);
    $zone = completudeZone('route.test');
    completudeKey();
    apiAs(userWithRole(Role::Admin), ['zones:write'])->putJson("/api/v1/zones/{$zone->id}/update-grants", ['grants' => [['tsig_key' => 'ddns.corp.test']]])->assertOk();
    $post = function (string $path, array $body) {
        $raw = json_encode($body, JSON_THROW_ON_ERROR);
        $ts = (string) time();

        return test()->call('POST', $path, [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_MAGICDNS_TIMESTAMP' => $ts,
            'HTTP_X_MAGICDNS_SIGNATURE' => hash_hmac('sha256', "{$ts}\nPOST\n{$path}\n{$raw}", 'test-secret-test-secret-test-secret!!'),
        ], $raw);
    };
    $body = ['node_id' => 'n1', 'key_name' => 'ddns.corp.test.', 'client_ip' => base64_encode(inet_pton('192.0.2.7')), 'prerequisites' => [],
        'ops' => [['kind' => 'add', 'record' => ['name' => 'h.route.test.', 'type' => 'A', 'content' => '192.0.2.8', 'ttl' => 30]]]];

    $post("/internal/v1/zones/{$zone->id}/update", $body)->assertOk()->assertJsonPath('rcode', 'NOERROR');
    $post('/internal/v1/zones/01JZZZZZZZZZZZZZZZZZZZZZZZ/update', $body)->assertNotFound();
    $post("/internal/v1/zones/{$zone->id}/update", [...$body, 'ops' => [['kind' => 'bogus']]])->assertUnprocessable();
    expect(DB::table('activity_log')->where('description', 'dynamic update')->value('properties'))->toContain('tsig:ddns.corp.test.')->toContain('192.0.2.7');
});

it('compiles the RFC 9432 catalog with exactly the eligible members (C7)', function () {
    app(TransferSettings::class)->fill(['catalog_enabled' => true])->save();
    $edge = Cluster::query()->create(['name' => 'edge']);
    $member = completudeZone('member.test', ['transfer_allow' => ['192.0.2.0/24']]);
    completudeZone('notransfer.test');
    completudeZone('opted-out.test', ['transfer_allow' => ['192.0.2.0/24'], 'in_catalog' => false]);
    completudeZone('restricted.test', ['transfer_allow' => ['192.0.2.0/24'], 'cluster_ids' => [$edge->id]]);

    $catalog = Zone::query()->where('type', 'catalog')->sole();
    expect($catalog->name)->toBe('catalog.magicdns.')
        ->and($catalog->records()->where('type', 'PTR')->pluck('content', 'name')->all())
        ->toBe([strtolower($member->id).'.zones.catalog.magicdns.' => 'member.test.'])
        ->and($catalog->records()->where('name', 'version.catalog.magicdns.')->value('content'))->toBe('2');

    // The single default also-notify (global `transfer` node-config section) reaches the catalog on save.
    $transfer = ['ixfr' => true, 'max_concurrent' => 10, 'timeout_secs' => 120, 'soa_check_secs' => 60, 'weekly_full_axfr' => false, 'notify' => true, 'also_notify' => ['192.0.2.53']];
    apiAs(userWithRole(Role::Admin), ['nodes:write'])->putJson('/api/v1/settings/node-config/transfer?scope=global', ['config' => $transfer])->assertOk();
    expect(Zone::query()->find($catalog->id)->also_notify)->toBe(['192.0.2.53']);

    // Not listed, not editable; turning the catalog off removes it.
    $api = apiAs(userWithRole(Role::Admin), ['zones:read', 'zones:write']);
    expect($api->getJson('/api/v1/zones')->json('data.*.name'))->not->toContain('catalog.magicdns.');
    $api->deleteJson("/api/v1/zones/{$catalog->id}")->assertForbidden();
    app(TransferSettings::class)->fill(['catalog_enabled' => false])->save();
    app(CompileCatalogZoneAction::class)->handle();
    expect(Zone::query()->where('type', 'catalog')->exists())->toBeFalse();
});

it('toggles view inheritance into gw_v1_views.isolated (C4)', function () {
    $admin = userWithRole(Role::Admin);
    $this->actingAs($admin)->post('/views', ['name' => 'lan', 'match_cidrs' => ['10.0.0.0/8'], 'inherit_default' => false])->assertRedirect();

    expect((bool) DB::table('gw_v1_views')->where('name', 'lan')->value('isolated'))->toBeTrue();
    apiAs($admin, ['zones:read'])->getJson('/api/v1/views/lan')->assertJsonPath('data.inherit_default', false);
});

it('accepts DoQ, DoH/3 and XoT destinations and only leftmost whole-label wildcards (C16)', function () {
    $zone = completudeZone('wild.test');
    $api = apiAs(userWithRole(Role::Admin), ['zones:write', 'records:write']);
    $api->postJson('/api/v1/zones', ['name' => 'fwd.test', 'type' => 'forward', 'forwarders' => ['quic://192.0.2.1@dns.example', 'h3://dns.example/dns-query']])->assertCreated();
    $api->postJson('/api/v1/zones', ['name' => 'sec.test', 'type' => 'slave', 'masters' => ['tls://192.0.2.1:853@ns1.example']])->assertCreated();
    $api->postJson('/api/v1/zones', ['name' => 'stub.test', 'type' => 'stub', 'masters' => ['tls://192.0.2.1@ns1.example']])->assertUnprocessable();

    $api->postJson("/api/v1/zones/{$zone->id}/records", ['type' => 'A', 'name' => '*', 'content' => '192.0.2.1'])->assertCreated();
    $api->postJson("/api/v1/zones/{$zone->id}/records", ['type' => 'A', 'name' => 'a.*', 'content' => '192.0.2.1'])->assertUnprocessable();
    $api->postJson("/api/v1/zones/{$zone->id}/records", ['type' => 'A', 'name' => '*x', 'content' => '192.0.2.1'])->assertUnprocessable();
});
