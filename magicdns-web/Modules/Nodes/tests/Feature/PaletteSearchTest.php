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
    Node::query()->where('name', 'ns1.edge.corp')->update(['ipv4' => '192.0.2.53']);
    $this->getJson('/palette/search?q=ip:192.0.2')->assertJsonPath('nodes.0.name', 'ns1.edge.corp')->assertJsonCount(1, 'nodes');

    // No global role and no team: nothing leaks.
    $this->actingAs(User::factory()->create())->getJson('/palette/search?q=ns')->assertOk()
        ->assertExactJson(['zones' => [], 'nodes' => [], 'records' => [], 'incidents' => [], 'users' => []]);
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

it('finds records by FQDN or IP with operators, incidents and users, five per group', function () {
    $admin = userWithRole(Role::Admin);
    $zone = apiAs($admin, ['zones:write'])->postJson('/api/v1/zones', [
        'name' => 'pal.test', 'soa_primary_ns' => 'ns1.pal.test', 'soa_admin_email' => 'hostmaster@pal.test',
    ])->assertCreated()->json('data.id');
    $records = apiAs($admin, ['records:write']);
    foreach ([['www', 'A', '10.1.2.3'], ['mail', 'A', '10.1.9.9'], ['www', 'AAAA', '2001:db8::1']] as [$name, $type, $content]) {
        $records->postJson("/api/v1/zones/{$zone}/records", ['name' => $name, 'type' => $type, 'content' => $content, 'ttl' => 300])->assertSuccessful();
    }
    $this->actingAs($admin);

    expect($this->getJson('/palette/search?q=www.pal.test')->json('records.*.content'))->toEqualCanonicalizing(['10.1.2.3', '2001:db8::1'])
        ->and($this->getJson('/palette/search?q=www.pal.test+tipo:AAAA')->json('records.*.content'))->toBe(['2001:db8::1'])
        ->and($this->getJson('/palette/search?q=10.1.2.3')->json('records.*.name'))->toBe(['www'])
        ->and($this->getJson('/palette/search?q=ip:10.1.0.0/16')->json('records'))->toHaveCount(2)
        ->and($this->getJson('/palette/search?q='.urlencode($admin->email).'&scope=users')->json('users.0.id'))->toBe($admin->id)
        ->and($this->getJson('/palette/search?q=www&scope=users')->json('records'))->toBe([]);
});
