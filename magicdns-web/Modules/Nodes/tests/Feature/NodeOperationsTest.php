<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Activity;
use Modules\Core\Models\Team;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\States\Online;
use Modules\Telemetry\Models\Incident;

function opsNode(?Cluster $cluster = null, string $name = 'ns1.ops.corp'): Node
{
    $node = Node::query()->create(['name' => $name, 'cluster_id' => $cluster?->id, 'role' => 'secondary', 'version' => '0.13.0', 'last_heartbeat_at' => now()]);
    $node->status->transitionTo(Online::class);

    return $node->refresh();
}

/**
 * @return array<string, mixed>
 */
function ednsConfig(int $udp): array
{
    return ['udp_payload_size' => $udp, 'nsid' => null, 'cookies' => true, 'extended_errors' => true, 'client_subnet' => false];
}

it('isolates with a reason: resource, audit and the open incident timeline carry it; reactivation clears it', function () {
    $node = opsNode();
    $incident = Incident::query()->create(['node_id' => $node->id, 'severity' => 'warn', 'category' => 'heartbeat_lost', 'title' => 't', 'fingerprint' => 'heartbeat_lost:'.$node->id]);
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);

    $api->postJson("/api/v1/nodes/{$node->id}/isolate", ['reason' => 'suspeita de envenenamento'])->assertOk()
        ->assertJsonPath('data.status', 'isolated')->assertJsonPath('data.isolation.reason', 'suspeita de envenenamento');

    $audit = Activity::query()->where('subject_id', $node->id)->where('event', 'updated')->get()
        ->map(fn ($a) => $a->attribute_changes?->toArray()['attributes']['isolation_reason'] ?? null)->filter()->values()->all();
    expect($audit)->toBe(['suspeita de envenenamento'])
        ->and($incident->events()->latest('id')->value('message'))->toContain('suspeita de envenenamento');

    $api->postJson("/api/v1/nodes/{$node->id}/reactivate")->assertOk()->assertJsonPath('data.isolation', null);
});

it('resolves node config node > cluster > global per section, expands ACLs and bumps the revision only on change', function () {
    $cluster = Cluster::query()->create(['name' => 'edge']);
    $node = opsNode($cluster);
    $other = opsNode(null, 'ns2.ops.corp');
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);

    $api->postJson('/api/v1/acls', ['name' => 'office', 'cidrs' => ['10.1.0.0/16']])->assertCreated();
    $api->putJson('/api/v1/settings/node-config/edns?scope=global', ['config' => ednsConfig(1232)])->assertOk();
    $api->putJson("/api/v1/settings/node-config/edns?scope=cluster:{$cluster->id}", ['config' => ednsConfig(1400)])->assertOk();
    $api->putJson("/api/v1/settings/node-config/acl?scope=node:{$node->id}", ['config' => ['allow' => ['acl:office', '192.0.2.0/24'], 'deny' => []]])->assertOk();
    $revision = NodeConfig::query()->find($node->id)->revision;

    $effective = $api->getJson("/api/v1/nodes/{$node->id}/config")->assertOk()->json('data');
    expect($effective['sections']['edns'])->toMatchArray(['source' => 'cluster'])
        ->and($effective['sections']['edns']['config']['udp_payload_size'])->toBe(1400)
        ->and($effective['sections']['acl']['config']['allow'])->toBe(['10.1.0.0/16', '192.0.2.0/24'])
        ->and($effective['state'])->toBe('local')
        ->and(NodeConfig::query()->find($other->id)->config['edns']['udp_payload_size'])->toBe(1232);

    // Same value again: no new revision.
    $api->putJson("/api/v1/settings/node-config/edns?scope=cluster:{$cluster->id}", ['config' => ednsConfig(1400)])->assertOk();
    expect(NodeConfig::query()->find($node->id)->revision)->toBe($revision);

    $api->putJson('/api/v1/settings/node-config/edns?scope=global', ['config' => ednsConfig(5000)])->assertUnprocessable();
    $api->deleteJson('/api/v1/acls/'.$api->getJson('/api/v1/acls')->json('data.0.id'))
        ->assertUnprocessable()->assertJsonValidationErrors(['acl' => "node:{$node->id}/acl"]);

    // Scope selector choices: each node with its configuration state.
    $this->actingAs(userWithRole(Role::Admin))->getJson('/settings/node-config')->assertOk()
        ->assertJsonPath('data.clusters.0.name', 'edge')
        ->assertJsonPath('data.nodes.0.state', 'local');
});

it('edits an external node keeping blank secrets, never returning them, and testing the connection unless forced', function () {
    $pdns = 'http://pdns.ops:8081/api/v1/servers/localhost';
    Http::fake([
        $pdns => Http::response(['daemon_type' => 'authoritative', 'version' => '4.9.18']),
        $pdns.'/*' => Http::response([]),
        'http://down.ext:8081/*' => Http::response(null, 500),
    ]);
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);
    $node = $api->postJson('/api/v1/nodes', [
        'name' => 'pdns1.ops', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'monitor_only',
        'endpoint' => 'http://pdns.ops:8081/', 'credentials' => ['api_key' => 'top-secret'],
    ])->assertCreated()->json('data');

    $response = $api->putJson("/api/v1/nodes/{$node['id']}", ['name' => 'pdns2.ops', 'credentials' => ['api_key' => '']])->assertOk()
        ->assertJsonPath('data.name', 'pdns2.ops');
    expect($response->getContent())->not->toContain('top-secret')
        ->and(Node::query()->find($node['id'])->credentials_encrypted['api_key'])->toBe('top-secret');

    $api->putJson("/api/v1/nodes/{$node['id']}", ['endpoint' => 'http://down.ext:8081/'])->assertUnprocessable()->assertJsonValidationErrors('endpoint');
    $api->putJson("/api/v1/nodes/{$node['id']}", ['endpoint' => 'http://down.ext:8081/', 'force' => true])->assertOk()
        ->assertJsonPath('data.endpoint', 'http://down.ext:8081');
});

it('persists the cluster preference, filters by it and refuses clusters outside the scope', function () {
    $mine = Cluster::query()->create(['name' => 'mine']);
    $theirs = Cluster::query()->create(['name' => 'theirs']);
    opsNode($mine);
    $team = Team::query()->create(['name' => 'ops']);
    $team->teamScopes()->create(['scope_type' => 'cluster', 'scope_id' => $mine->id]);
    $user = User::factory()->create();
    $team->users()->attach($user->id, ['role' => Role::Operator->value]);

    $this->actingAs($user)->put('/preferences', ['cluster_id' => $mine->id])->assertRedirect();
    expect($user->refresh()->preferences['cluster_id'])->toBe($mine->id);
    $this->actingAs($user)->get('/topology')->assertInertia(fn ($page) => $page->where('clusterFilter.selected', $mine->id)->where('clusterHealth.total', 1));

    $this->actingAs($user)->put('/preferences', ['cluster_id' => $theirs->id])->assertForbidden();
    $this->actingAs($user)->get('/topology?cluster='.$theirs->id)->assertForbidden();
    apiAs($user, ['logs:read'])->getJson('/api/v1/logs?filter[cluster]='.$theirs->id)->assertForbidden();
});

it('reports node health', function () {
    opsNode();
    apiAs(userWithRole(Role::Admin), ['nodes:read'])->getJson('/api/v1/health/nodes')->assertOk()
        ->assertJsonPath('data.0.name', 'ns1.ops.corp')->assertJsonPath('data.0.zones_pending', 0)->assertJsonPath('data.0.config_state', 'local');
});

it('serves the install script without secrets and the CA', function () {
    $this->get('/install/node.sh')->assertOk()->assertSee('PANEL_URL=\''.rtrim((string) config('app.url'), '/').'\'', false)
        ->assertDontSee('__MAGICDNS_PANEL_URL__')->assertSee('https://github.com/magicmidia/magic-dns/releases/download', false);
    $this->get('/install/ca.pem')->assertOk()->assertSee('BEGIN CERTIFICATE');
});
