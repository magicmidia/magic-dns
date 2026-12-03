<?php

declare(strict_types=1);

use Inertia\Testing\AssertableInertia as Assert;
use Modules\Core\Enums\Role;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\NodeSetting;

function externalServer(string $name, ?array $roles = null): Node
{
    return Node::query()->create([
        'name' => $name, 'role' => 'external', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'monitor_only',
        'endpoint' => 'http://pdns.ext:8081', 'credentials_encrypted' => ['api_key' => 'x'], 'server_roles' => $roles,
    ]);
}

it('lists every server with its role tabs: declared roles first, else the capabilities', function () {
    $native = Node::query()->create(['name' => 'ns1.edge', 'role' => 'edge', 'server_roles' => ['recursive', 'filter']]);
    $native->forceFill(['metrics' => ['qps' => 12.34, 'latency_p50_us' => 800]])->save();
    externalServer('pdns-declared', ['authoritative_secondary']);
    externalServer('pdns-derived');

    $this->actingAs(userWithRole(Role::Admin))->get('/drivers')->assertInertia(fn (Assert $page) => $page
        ->has('nodes', 3)
        ->where('nodes.0.name', 'ns1.edge')->where('nodes.0.external', false)->where('nodes.0.role_filters', ['recursive', 'filter'])
        ->where('nodes.0.qps', 12.3)->where('nodes.0.latency_p50_us', 800)
        ->where('nodes.1.name', 'pdns-declared')->where('nodes.1.role_filters', ['authoritative'])
        // PowerDNS Authoritative: zones, no forwarding or filtering.
        ->where('nodes.2.name', 'pdns-derived')->where('nodes.2.role_filters', ['authoritative']));
});

it('writes the changed sections of the server form at the node scope of a magic-dnsd node', function () {
    $node = Node::query()->create(['name' => 'ns2.edge', 'role' => 'edge']);
    $transfer = ['ixfr' => false, 'max_concurrent' => 10, 'timeout_secs' => 120, 'soa_check_secs' => 60, 'weekly_full_axfr' => false, 'notify' => true, 'also_notify' => ['192.0.2.9']];
    $this->actingAs(userWithRole(Role::Admin));

    $this->put("/nodes/{$node->id}/profile", [
        'server_roles' => ['authoritative_primary'],
        'service' => ['transfer' => ['tsig_key' => 'xfr.', 'allow_transfer' => ['192.0.2.0/24'], 'bogus' => 1]],
        'config' => ['transfer' => [...$transfer, 'max_concurrent' => 0]],
    ])->assertSessionHasErrors('config.transfer.max_concurrent');
    expect(NodeSetting::query()->count())->toBe(0);

    $this->put("/nodes/{$node->id}/profile", [
        'server_roles' => ['authoritative_primary'],
        'service' => ['transfer' => ['tsig_key' => 'xfr.', 'allow_transfer' => ['192.0.2.0/24'], 'bogus' => 1]],
        'config' => ['transfer' => $transfer],
    ])->assertSessionHasNoErrors();

    $node->refresh();
    expect($node->server_roles)->toBe(['authoritative_primary'])
        ->and($node->service)->toBe(['transfer' => ['tsig_key' => 'xfr.', 'allow_transfer' => ['192.0.2.0/24']]])
        ->and(NodeSetting::query()->where(['scope_type' => 'node', 'scope_id' => $node->id, 'section' => 'transfer'])->value('config'))->toEqual($transfer)
        ->and(NodeConfig::query()->whereKey($node->id)->value('config')['transfer'])->toEqual($transfer);
});

it('keeps the form informative on external engines', function () {
    $node = externalServer('pdns-info');
    $this->actingAs(userWithRole(Role::Admin));

    $this->put("/nodes/{$node->id}/profile", ['config' => ['listen' => []]])->assertSessionHasErrors('config');
    $this->put("/nodes/{$node->id}/profile", ['service' => ['protocols' => ['dns' => true, 'dot' => ['bad'], 'doh' => [], 'doq' => []]]])
        ->assertSessionHasErrors('service.protocols.dot.0');
    $this->put("/nodes/{$node->id}/profile", ['service' => ['protocols' => ['dns' => true, 'dot' => ['192.0.2.1:853'], 'doh' => [], 'doq' => []]]])
        ->assertSessionHasNoErrors();

    expect($node->refresh()->service)->toBe(['protocols' => ['dns' => true, 'dot' => ['192.0.2.1:853'], 'doh' => [], 'doq' => []]])
        ->and(NodeSetting::query()->count())->toBe(0);
});

it('leaves the deleted server page for the server list', function () {
    $node = externalServer('pdns-gone');
    $this->actingAs(userWithRole(Role::Admin));

    $this->from("/nodes/{$node->id}")->delete("/nodes/{$node->id}")->assertRedirect('/drivers');
    $other = externalServer('pdns-other');
    $this->from('/topology')->delete("/nodes/{$other->id}")->assertRedirect('/topology');
});
