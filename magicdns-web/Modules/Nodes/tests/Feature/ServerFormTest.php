<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Inertia\Testing\AssertableInertia as Assert;
use Modules\Core\Enums\Role;
use Modules\Nodes\Actions\ResolveNodeConfigAction;
use Modules\Nodes\Events\NodeConfigSavedEvent;
use Modules\Nodes\Models\NamedAcl;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeConfig;
use Modules\Nodes\Models\NodeSetting;
use Modules\Zones\Models\TsigKey;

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
    Event::fake([NodeConfigSavedEvent::class]);
    TsigKey::query()->create(['name' => 'xfr.', 'algorithm' => 'hmac-sha256', 'secret' => 'x']);
    $node = Node::query()->create(['name' => 'ns2.edge', 'role' => 'edge']);
    $transfer = ['ixfr' => false, 'max_concurrent' => 10, 'timeout_secs' => 120, 'soa_check_secs' => 60, 'weekly_full_axfr' => false, 'notify' => true, 'also_notify' => ['192.0.2.9']];
    $this->actingAs(userWithRole(Role::Admin));

    $this->put("/nodes/{$node->id}/profile", [
        'server_roles' => ['authoritative_primary'],
        'service' => ['transfer' => ['tsig_key' => 'xfr.', 'allow_transfer' => ['192.0.2.0/24'], 'bogus' => 1]],
        'config' => ['transfer' => [...$transfer, 'max_concurrent' => 0]],
    ])->assertSessionHasErrors('config.transfer.max_concurrent');
    $this->put("/nodes/{$node->id}/profile", ['service' => ['transfer' => ['tsig_key' => 'unknown.']]])->assertSessionHasErrors('service.transfer.tsig_key');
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
    Event::assertDispatched(NodeConfigSavedEvent::class, fn (NodeConfigSavedEvent $e): bool => $e->section === 'transfer' && $e->scopeType === 'node' && $e->scopeId === $node->id);
});

it('gives the form the stored sections, so named ACL references survive an edit', function () {
    NamedAcl::query()->create(['name' => 'office', 'cidrs' => ['198.51.100.0/24']]);
    NodeSetting::query()->create(['scope_type' => 'global', 'scope_id' => '', 'section' => 'recursion', 'config' => ['enabled' => true, 'allow' => ['acl:office']]]);
    $node = Node::query()->create(['name' => 'ns3.edge', 'role' => 'edge']);
    app(ResolveNodeConfigAction::class)->handle();

    $this->actingAs(userWithRole(Role::Admin))->get("/nodes/{$node->id}")->assertInertia(fn (Assert $page) => $page
        // Display: expanded; form base: the reference, inherited from the global scope.
        ->where('node.forwarding.allow', ['198.51.100.0/24'])
        ->where('node.raw_sections.recursion.allow', ['acl:office'])
        ->where('node.raw_sections.transfer', null));
});

it('turns recursion on and off at the node scope with the recursive role, keeping named ACLs', function () {
    Event::fake([NodeConfigSavedEvent::class]);
    NamedAcl::query()->create(['name' => 'office', 'cidrs' => ['198.51.100.0/24']]);
    $recursion = ['allow' => ['acl:office'], 'mode' => 'recursive', 'upstreams' => [], 'strict_tls' => false, 'cache_entries' => 1000,
        'cache_min_ttl' => 0, 'cache_max_ttl' => 86400, 'negative_ttl_max' => 3600, 'serve_stale' => true, 'serve_stale_secs' => 86400,
        'prefetch' => true, 'prefetch_percent' => 90, 'dnssec_validation' => true, 'negative_trust_anchors' => [], 'qname_minimization' => true,
        'aggressive_nsec' => false, 'case_randomization' => false, 'max_inflight_per_client' => 100, 'dns64_prefix' => '',
        'rebinding_protection' => false, 'address_family' => 'auto'];
    NodeSetting::query()->create(['scope_type' => 'global', 'scope_id' => '', 'section' => 'recursion', 'config' => [...$recursion, 'enabled' => false]]);
    $node = Node::query()->create(['name' => 'ns4.edge', 'role' => 'edge', 'server_roles' => ['authoritative_primary']]);
    $stored = fn () => NodeSetting::query()->where(['scope_type' => 'node', 'scope_id' => $node->id, 'section' => 'recursion'])->value('config');
    $this->actingAs(userWithRole(Role::Admin));

    // Same role set: nothing written.
    $this->put("/nodes/{$node->id}/profile", ['server_roles' => ['authoritative_primary']])->assertSessionHasNoErrors();
    expect($stored())->toBeNull();

    $this->put("/nodes/{$node->id}/profile", ['server_roles' => ['authoritative_primary', 'recursive']])->assertSessionHasNoErrors();
    expect($stored())->toMatchArray(['enabled' => true, 'allow' => ['acl:office']]);

    $this->put("/nodes/{$node->id}/profile", ['server_roles' => ['authoritative_primary']])->assertSessionHasNoErrors();
    expect($stored())->toMatchArray(['enabled' => false, 'allow' => ['acl:office']]);
    Event::assertDispatchedTimes(NodeConfigSavedEvent::class, 2);
});

it('keeps the form informative on external engines', function () {
    $node = externalServer('pdns-info');
    $this->actingAs(userWithRole(Role::Admin));

    $this->put("/nodes/{$node->id}/profile", ['config' => ['listen' => []]])->assertSessionHasErrors('config');
    $this->put("/nodes/{$node->id}/profile", ['service' => ['protocols' => ['dns' => true, 'dot' => ['bad'], 'doh' => [], 'doq' => []]]])
        ->assertSessionHasErrors('service.protocols.dot.0');
    $this->put("/nodes/{$node->id}/profile", ['service' => ['protocols' => ['dns' => true, 'dot' => ['192.0.2.1:853'], 'doh' => [], 'doq' => []]]])
        ->assertSessionHasNoErrors();

    expect($node->refresh()->service)->toEqual(['protocols' => ['dns' => true, 'dot' => ['192.0.2.1:853'], 'doh' => [], 'doq' => []]])
        ->and(NodeSetting::query()->count())->toBe(0);
});

it('leaves the deleted server page for the server list', function () {
    $node = externalServer('pdns-gone');
    $this->actingAs(userWithRole(Role::Admin));

    $this->from("/nodes/{$node->id}")->delete("/nodes/{$node->id}")->assertRedirect('/drivers');
    $other = externalServer('pdns-other');
    $this->from('/topology')->delete("/nodes/{$other->id}")->assertRedirect('/topology');
});
