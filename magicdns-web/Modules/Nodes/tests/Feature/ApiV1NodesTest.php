<?php

declare(strict_types=1);

use Modules\Core\Enums\Role;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Online;

function apiNode(): Node
{
    $cluster = Cluster::query()->create(['name' => 'edge']);
    $node = Node::query()->create(['name' => 'ns1.edge.corp', 'cluster_id' => $cluster->id, 'role' => 'secondary', 'version' => '0.4.0']);
    $node->status->transitionTo(Online::class);

    return $node;
}

it('isolates and reactivates a node by name, refusing invalid transitions with 409', function () {
    $node = apiNode();
    $api = apiAs(userWithRole(Role::Operator), ['nodes:read', 'nodes:write']);

    $api->postJson('/api/v1/nodes/ns1.edge.corp/isolate')->assertOk()
        ->assertJsonPath('data.status', 'isolated')
        ->assertJsonPath('data.cluster.name', 'edge');
    $api->postJson("/api/v1/nodes/{$node->id}/isolate")->assertStatus(409)->assertJsonStructure(['message']);
    $api->postJson("/api/v1/nodes/{$node->id}/reactivate")->assertOk()->assertJsonPath('data.status', 'online');
    $api->postJson("/api/v1/nodes/{$node->id}/reactivate")->assertStatus(409);
    $api->postJson("/api/v1/nodes/{$node->id}/resync")->assertAccepted();
    $api->postJson('/api/v1/nodes/missing/resync')->assertNotFound();

    apiAs(userWithRole(Role::Viewer), ['nodes:read', 'nodes:write'])->postJson("/api/v1/nodes/{$node->id}/isolate")->assertForbidden();
});

it('flushes a node cache over the API and exposes cache stats', function () {
    $node = apiNode();
    $node->update(['cache_stats' => ['recursion_enabled' => true, 'entries' => 5, 'hits' => 0, 'misses' => 0]]);
    $api = apiAs(userWithRole(Role::Operator), ['nodes:read', 'nodes:write']);

    $api->postJson("/api/v1/nodes/{$node->id}/cache/flush", ['domain' => 'corp.test'])->assertAccepted();
    $api->postJson("/api/v1/nodes/{$node->id}/cache/flush")->assertAccepted();
    $api->postJson("/api/v1/nodes/{$node->id}/cache/flush", ['domain' => '-bad-.test'])->assertUnprocessable()->assertJsonValidationErrors('domain');
    $api->getJson("/api/v1/nodes/{$node->id}")->assertJsonPath('data.cache', [
        'recursion_enabled' => true, 'entries' => 5, 'hits' => 0, 'misses' => 0, 'hit_ratio' => null,
    ]);

    apiAs(userWithRole(Role::Operator), ['nodes:read'])->postJson("/api/v1/nodes/{$node->id}/cache/flush")->assertForbidden();
});

it('reports node detail and sync status in the documented shapes', function () {
    $node = apiNode();
    $zone = apiAs(userWithRole(Role::Admin), ['zones:write'])->postJson('/api/v1/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ])->assertCreated()->json('data');
    NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $zone['id'], 'synced_serial' => $zone['serial'], 'status' => 'synced', 'lag_ms' => 0]);

    $api = apiAs(userWithRole(Role::Viewer), ['nodes:read']);

    $api->getJson('/api/v1/nodes?filter[cluster]=edge&filter[status]=online')->assertOk()->assertJsonCount(1, 'data')
        ->assertJsonPath('data.0.zones_synced', 1)->assertJsonPath('data.0.zones_total', 1)
        ->assertJsonMissingPath('data.0.zones');
    $api->getJson("/api/v1/nodes/{$node->id}")->assertOk()->assertJsonPath('data.driver', 'magic-dns')->assertJsonPath('data.zones', [[
        'zone_id' => $zone['id'], 'zone' => 'corp.test.', 'synced_serial' => $zone['serial'],
        'zone_serial' => $zone['serial'], 'status' => 'synced', 'lag_ms' => 0, 'warnings' => [], 'ds' => [],
    ]]);
    $api->getJson('/api/v1/sync/status?filter[zone]=corp.test')->assertOk()->assertExactJson(['data' => [[
        'zone' => 'corp.test.', 'zone_serial' => $zone['serial'],
        'nodes' => [['node' => 'ns1.edge.corp', 'synced_serial' => $zone['serial'], 'status' => 'synced', 'lag_ms' => 0]],
    ]]]);
    $api->postJson("/api/v1/nodes/{$node->id}/resync")->assertForbidden();
});
