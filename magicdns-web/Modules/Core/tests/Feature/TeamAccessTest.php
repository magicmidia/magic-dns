<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Activity;
use Modules\Core\Models\Team;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Zones\Models\Zone;

/**
 * Zones a.test, b.test, c.test; b.test restricted to cluster "edge" (docs/16 C2); cluster "core" with its own node.
 *
 * @return array{zones: array<string, Zone>, edge: Node, core: Node}
 */
function teamFixture(): array
{
    $admin = apiAs(userWithRole(Role::Admin), ['zones:write']);
    $zones = [];
    foreach (['a', 'b', 'c'] as $name) {
        $id = $admin->postJson('/api/v1/zones', [
            'name' => "{$name}.test", 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
        ])->assertCreated()->json('data.id');
        $zones[$name] = Zone::query()->findOrFail($id);
    }

    $edge = Node::query()->create(['name' => 'ns1.edge', 'role' => 'secondary', 'cluster_id' => Cluster::query()->create(['name' => 'edge'])->id]);
    $core = Node::query()->create(['name' => 'ns1.core', 'role' => 'secondary', 'cluster_id' => Cluster::query()->create(['name' => 'core'])->id]);
    NodeZoneSync::query()->create(['node_id' => $edge->id, 'zone_id' => $zones['b']->id, 'status' => 'synced']);
    DB::table('zone_clusters')->insert(['zone_id' => $zones['b']->id, 'cluster_id' => $edge->cluster_id]);

    return ['zones' => $zones, 'edge' => $edge, 'core' => $core];
}

/**
 * @param  list<array{0: string, 1: string}>  $scopes  [type, id]
 */
function teamMember(Role $teamRole, array $scopes, ?Role $globalRole = null): User
{
    $user = $globalRole ? userWithRole($globalRole) : User::factory()->create();
    $team = Team::query()->create(['name' => 'team-'.$user->id]);
    $team->users()->attach($user->id, ['role' => $teamRole->value]);
    foreach ($scopes as [$type, $id]) {
        $team->teamScopes()->create(['scope_type' => $type, 'scope_id' => $id]);
    }

    return $user;
}

it('resolves team scopes: zone direct, zone via cluster, node via cluster, out of scope denied', function () {
    ['zones' => $z, 'edge' => $edge, 'core' => $core] = teamFixture();
    $operator = teamMember(Role::Operator, [['zone', $z['a']->id], ['cluster', (string) $edge->cluster_id]]);

    expect($operator->can('update', $z['a']))->toBeTrue()            // listed directly
        ->and($operator->can('manageRecords', $z['b']))->toBeTrue()  // restricted to a scoped cluster
        ->and($operator->can('view', $z['c']))->toBeFalse()          // out of scope
        ->and($operator->can('manage', $edge))->toBeTrue()
        ->and($operator->can('manage', $core))->toBeFalse()
        ->and($operator->can('create', Zone::class))->toBeFalse()    // new zones need the global permission
        ->and($operator->can('zones.manage'))->toBeTrue()            // coarse route check
        ->and($operator->can('zones.manage', $z['c']))->toBeFalse()  // coarse gate never authorizes a resource
        ->and($operator->can('telemetry.view'))->toBeFalse();        // not a scoped permission

    // A zone restricted to clusters is covered only when every one of them is scoped.
    DB::table('zone_clusters')->insert([['zone_id' => $z['c']->id, 'cluster_id' => $edge->cluster_id], ['zone_id' => $z['c']->id, 'cluster_id' => $core->cluster_id]]);
    expect($operator->can('view', $z['c']->refresh()))->toBeFalse();

    $viewer = teamMember(Role::Viewer, [['zone', $z['a']->id]]);
    expect($viewer->can('view', $z['a']))->toBeTrue()->and($viewer->can('update', $z['a']))->toBeFalse();

    // Global role wins over a weaker team role.
    $global = teamMember(Role::Viewer, [['zone', $z['a']->id]], Role::Operator);
    expect($global->can('update', $z['c']))->toBeTrue()->and($global->can('manage', $core))->toBeTrue();
});

it('lists only scoped zones in the UI and the API, and keeps token abilities on top', function () {
    ['zones' => $z, 'edge' => $edge] = teamFixture();
    $user = teamMember(Role::Operator, [['zone', $z['a']->id], ['cluster', (string) $edge->cluster_id]]);

    $this->actingAs($user)->get('/zones')->assertOk()
        ->assertInertia(fn ($page) => $page->component('Zones::Index', false)->has('zones.data', 2)->where('zones.data.0.name', 'a.test.')->where('zones.data.1.name', 'b.test.'));
    $this->actingAs($user)->get("/zones/{$z['c']->id}")->assertForbidden();
    $this->actingAs($user)->get('/topology')->assertOk()
        ->assertInertia(fn ($page) => $page->component('Nodes::Topology', false)->has('nodes', 1)->where('nodes.0.name', 'ns1.edge'));

    $api = apiAs($user, ['zones:read', 'nodes:read']);
    expect($api->getJson('/api/v1/zones')->assertOk()->json('data.*.name'))->toBe(['a.test.', 'b.test.']);
    $api->getJson('/api/v1/zones/c.test')->assertForbidden();
    $api->getJson('/api/v1/nodes')->assertOk()->assertJsonPath('data.*.name', ['ns1.edge']);
    // In scope, but the token lacks records:write.
    $api->postJson('/api/v1/zones/a.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertForbidden();

    apiAs($user, ['records:write'])->postJson('/api/v1/zones/a.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertCreated();
    apiAs($user, ['records:write'])->postJson('/api/v1/zones/c.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertForbidden();
});

it('manages teams with members and scopes, requiring at least one scope, and audits the changes', function () {
    ['zones' => $z] = teamFixture();
    $member = User::factory()->create();
    $admin = userWithRole(Role::Admin);

    $this->actingAs($admin)->post('/teams', ['name' => 'NOC', 'members' => [['user_id' => $member->id, 'role' => 'operator']], 'scopes' => []])
        ->assertSessionHasErrors('scopes');

    $this->actingAs($admin)->post('/teams', [
        'name' => 'NOC', 'description' => null,
        'members' => [['user_id' => $member->id, 'role' => 'operator']],
        'scopes' => [['type' => 'zone', 'id' => $z['a']->id]],
    ])->assertSessionHasNoErrors();

    expect($member->can('update', $z['a']))->toBeTrue()
        ->and(Activity::query()->pluck('description')->all())->toContain('team members changed', 'team scopes changed');

    $this->actingAs(userWithRole(Role::Operator))->get('/teams')->assertForbidden();
});
