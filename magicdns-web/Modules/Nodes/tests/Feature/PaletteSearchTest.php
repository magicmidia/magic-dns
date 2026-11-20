<?php

declare(strict_types=1);

use App\Models\User;
use Modules\Core\Enums\Role;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;

it('finds nodes by name for the command palette only inside the user scope', function () {
    $cluster = Cluster::query()->create(['name' => 'edge']);
    Node::query()->create(['name' => 'ns1.edge.corp', 'cluster_id' => $cluster->id, 'role' => 'secondary']);
    Node::query()->create(['name' => 'ns2.edge.corp', 'cluster_id' => $cluster->id, 'role' => 'secondary']);

    $this->actingAs(userWithRole(Role::Viewer))->getJson('/palette/search?q=NS2')->assertOk()
        ->assertJsonPath('nodes.0.name', 'ns2.edge.corp')
        ->assertJsonPath('nodes.0.manageable', false)
        ->assertJsonCount(1, 'nodes');

    // No global role and no team: nothing leaks.
    $this->actingAs(User::factory()->create())->getJson('/palette/search?q=ns')->assertOk()
        ->assertExactJson(['zones' => [], 'nodes' => []]);
});

it('filters and sorts the API node list with the query builder', function () {
    $cluster = Cluster::query()->create(['name' => 'edge']);
    Node::query()->create(['name' => 'b.edge', 'cluster_id' => $cluster->id, 'role' => 'secondary']);
    Node::query()->create(['name' => 'a.edge', 'cluster_id' => $cluster->id, 'role' => 'secondary']);
    $api = apiAs(userWithRole(Role::Viewer), ['nodes:read']);

    expect($api->getJson('/api/v1/nodes?sort=-name')->assertOk()->json('data.*.name'))->toBe(['b.edge', 'a.edge'])
        ->and($api->getJson('/api/v1/nodes?filter[name]=A.ED')->json('data.*.name'))->toBe(['a.edge']);
    $api->getJson('/api/v1/nodes?sort=secret')->assertStatus(400);
});
