<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Team;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Nodes\Jobs\DeleteZoneFromDriverJob;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\Support\NodeDriver;
use Modules\Telemetry\Actions\RunDetectorsAction;
use Modules\Telemetry\Models\Incident;

const EXT_PDNS = 'http://pdns.ext:8081/api/v1/servers/localhost';

/**
 * PowerDNS fake: server info + statistics, every zone missing (create path), writes accepted.
 */
function fakePdns(int $writeStatus = 201, array $extra = []): void
{
    // $extra first (first match wins) and replacing same-key defaults.
    Http::fake($extra + [EXT_PDNS => Http::response(['daemon_type' => 'authoritative', 'version' => '4.9.18']),
        EXT_PDNS.'/statistics' => Http::response([['name' => 'uptime', 'type' => 'StatisticItem', 'value' => '42']]),
        EXT_PDNS.'/zones/*' => fn (Request $r) => $r->method() === 'GET' ? Http::response(['error' => 'Not Found'], 404) : Http::response(null, $writeStatus),
        EXT_PDNS.'/zones' => Http::response([], $writeStatus),
        EXT_PDNS.'/cache/flush*' => Http::response(['count' => 1]),
    ]);
}

function externalNode(string $mode = 'managed'): array
{
    return apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write'])->postJson('/api/v1/nodes', [
        'name' => 'pdns1.corp', 'driver_type' => 'powerdns-auth', 'sync_mode' => $mode,
        'endpoint' => 'http://pdns.ext:8081/', 'credentials' => ['api_key' => 'top-secret'],
    ])->assertCreated()->json('data');
}

function apiZone(string $name = 'corp.test'): array
{
    return apiAs(userWithRole(Role::Admin), ['zones:write'])->postJson('/api/v1/zones', [
        'name' => $name, 'soa_primary_ns' => "ns1.{$name}", 'soa_admin_email' => "hostmaster@{$name}",
    ])->assertCreated()->json('data');
}

it('creates external nodes from the driver form, never exposing credentials, and polls their health', function () {
    fakePdns();
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);

    $api->postJson('/api/v1/nodes', ['name' => 'x', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'managed', 'endpoint' => 'ftp://x'])
        ->assertUnprocessable()->assertJsonValidationErrors(['endpoint', 'credentials.api_key']);
    $api->postJson('/api/v1/nodes', ['name' => 'x', 'driver_type' => 'not-a-driver', 'sync_mode' => 'managed'])->assertJsonValidationErrors('driver_type');
    $api->postJson('/api/v1/nodes', ['name' => 'x', 'driver_type' => 'magic-dns', 'sync_mode' => 'managed'])->assertJsonValidationErrors('driver_type');

    $node = externalNode();

    expect($node)->toMatchArray(['driver' => 'powerdns-auth', 'sync_mode' => 'managed', 'endpoint' => 'http://pdns.ext:8081', 'status' => 'online', 'version' => '4.9.18'])
        ->and(json_encode($node))->not->toContain('top-secret')
        ->and(DB::table('nodes')->where('id', $node['id'])->value('credentials_encrypted'))->not->toContain('top-secret')
        ->and(Node::query()->find($node['id'])->credentials_encrypted)->toBe(['api_key' => 'top-secret', 'server_id' => 'localhost', 'insecure_tls' => false]);

    $api->postJson("/api/v1/nodes/{$node['id']}/test")->assertOk()
        ->assertJsonPath('data.ok', true)->assertJsonPath('data.version', '4.9.18')->assertJsonPath('data.capabilities.zones', true);

    Node::query()->whereKey($node['id'])->update(['endpoint' => 'http://down.ext']);
    Http::fake(['down.ext/*' => Http::response('down', 503)]);
    (new PollDriverHealthJob)->handle(app(NodeDriver::class));
    expect(Node::query()->find($node['id'])->status->getValue())->toBe('offline');
});

it('pushes linked zones on publish, removes them on unlink and refuses incompatible zones', function () {
    fakePdns();
    $node = externalNode();
    $zone = apiZone();
    // apiAs() swaps the bearer of the test case: re-issue it after other calls.
    $api = fn () => apiAs(userWithRole(Role::Operator), ['nodes:read', 'nodes:write']);

    $api()->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => ['corp.test']])->assertOk()
        ->assertJsonPath('data.0.zone', 'corp.test.')->assertJsonPath('data.0.status', 'synced')->assertJsonPath('data.0.synced_serial', $zone['serial']);
    Http::assertSent(fn (Request $r): bool => $r->method() === 'POST' && $r->url() === EXT_PDNS.'/zones' && $r['name'] === 'corp.test.');

    // A record change publishes a new revision → pushed again.
    apiAs(userWithRole(Role::Admin), ['records:write'])->postJson('/api/v1/zones/corp.test/records', ['type' => 'A', 'name' => 'www', 'content' => '192.0.2.1'])->assertCreated();
    expect(NodeZoneSync::query()->where('node_id', $node['id'])->value('synced_serial'))->toBeGreaterThan($zone['serial']);

    $forward = apiAs(userWithRole(Role::Admin), ['zones:write'])->postJson('/api/v1/zones', ['name' => 'fwd.test', 'type' => 'forward', 'forwarders' => ['192.0.2.53']])->assertCreated()->json('data');
    $api()->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => [$zone['id'], $forward['id']]])->assertJsonValidationErrors('zones.1');

    $api()->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => []])->assertOk()->assertJsonCount(0, 'data');
    Http::assertSent(fn (Request $r): bool => $r->method() === 'DELETE' && $r->url() === EXT_PDNS.'/zones/corp.test.');
});

it('marks the link failed after the last retry and opens a driver_sync incident', function () {
    fakePdns(writeStatus: 422);
    $node = externalNode();
    apiZone();

    apiAs(userWithRole(Role::Operator), ['nodes:read', 'nodes:write'])->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => ['corp.test']])->assertOk()
        ->assertJsonPath('data.0.status', 'failed')->assertJsonPath('data.0.last_error', fn (string $e): bool => str_contains($e, 'HTTP 422'));

    app(RunDetectorsAction::class)->handle();

    expect(Incident::query()->where('category', 'driver_sync')->where('node_id', $node['id'])->count())->toBe(1);
});

it('never writes to monitor_only nodes, even with a link row', function () {
    fakePdns();
    $node = externalNode('monitor_only');
    $zone = apiZone();

    apiAs(userWithRole(Role::Operator), ['nodes:read', 'nodes:write'])->putJson("/api/v1/nodes/{$node['id']}/zones", ['zones' => ['corp.test']])
        ->assertJsonValidationErrors('zones');

    NodeZoneSync::query()->create(['node_id' => $node['id'], 'zone_id' => $zone['id'], 'status' => 'pending']);
    Http::fake();
    PushZoneToDriverJob::dispatch($node['id'], $zone['id']);

    Http::assertNothingSent();
    expect(NodeZoneSync::query()->where('node_id', $node['id'])->first())
        ->status->value->toBe('failed')
        ->last_error->toContain('monitor_only');
});

it('imports zones from the server but links only those without warnings (the push would delete what was skipped)', function () {
    $clean = ['name' => 'clean.test.', 'kind' => 'Native', 'serial' => 7, 'soa_edit_api' => '', 'rrsets' => [
        ['name' => 'clean.test.', 'type' => 'SOA', 'ttl' => 300, 'records' => [['content' => 'ns1.clean.test. hostmaster.clean.test. 7 3600 600 1209600 300']]],
        ['name' => 'clean.test.', 'type' => 'NS', 'ttl' => 300, 'records' => [['content' => 'ns1.clean.test.']]],
    ]];
    fakePdns(extra: [
        EXT_PDNS.'/zones' => Http::response([['name' => 'legacy.test.', 'kind' => 'Native'], ['name' => 'clean.test.', 'kind' => 'Native']]),
        EXT_PDNS.'/zones/clean.test.' => Http::response($clean),
        EXT_PDNS.'/zones/legacy.test.' => Http::response(['name' => 'legacy.test.', 'kind' => 'Native', 'serial' => 5, 'soa_edit_api' => '', 'rrsets' => [
            ['name' => 'legacy.test.', 'type' => 'SOA', 'ttl' => 300, 'records' => [['content' => 'ns1.legacy.test. hostmaster.legacy.test. 5 3600 600 1209600 300']]],
            ['name' => 'legacy.test.', 'type' => 'NS', 'ttl' => 300, 'records' => [['content' => 'ns1.legacy.test.'], ['content' => 'ns2.legacy.test.']]],
            ['name' => 'www.legacy.test.', 'type' => 'A', 'ttl' => 300, 'records' => [['content' => '192.0.2.7'], ['content' => '999.1.1.1']]],
            ['name' => 'legacy.test.', 'type' => 'HINFO', 'ttl' => 300, 'records' => [['content' => '"PC" "Linux"']]],
        ]]),
    ]);
    $node = externalNode();
    $api = apiAs(userWithRole(Role::Admin), ['nodes:write', 'zones:write']);

    $api->postJson("/api/v1/nodes/{$node['id']}/import", ['dry_run' => true])->assertOk()
        ->assertJsonPath('data.0', ['name' => 'legacy.test.', 'type' => 'native', 'serial' => 5, 'records' => 4, 'warnings' => [__(':type records at :name were skipped (type not supported by MagicDNS).', ['type' => 'HINFO', 'name' => 'legacy.test.'])], 'exists' => false]);

    Queue::fake([PushZoneToDriverJob::class]);
    $result = $api->postJson("/api/v1/nodes/{$node['id']}/import", ['link' => true])->assertOk()->json('data');
    $created = collect($result['created'])->keyBy('name');
    $legacyId = DB::table('zones')->where('name', 'legacy.test.')->value('id');

    expect($created['legacy.test.'])->toMatchArray(['imported' => 3, 'linked' => false])
        ->and($created['legacy.test.']['warnings'])->toHaveCount(2)
        ->and($created['legacy.test.']['not_linked_reason'])->toContain('2')
        ->and($created['clean.test.'])->toMatchArray(['linked' => true, 'not_linked_reason' => null])
        ->and(DB::table('records')->join('zones', 'zones.id', '=', 'records.zone_id')->where('zones.name', 'legacy.test.')->where('records.type', 'NS')->count())->toBe(2)
        ->and(NodeZoneSync::query()->where('node_id', $node['id'])->where('zone_id', $legacyId)->exists())->toBeFalse()
        ->and(NodeZoneSync::query()->where('node_id', $node['id'])->count())->toBe(1);
    Queue::assertPushed(PushZoneToDriverJob::class, 1);
    Queue::assertNotPushed(PushZoneToDriverJob::class, fn (PushZoneToDriverJob $job): bool => $job->zoneId === $legacyId);

    $api->postJson("/api/v1/nodes/{$node['id']}/import", [])->assertOk()->assertJsonPath('data.skipped.0.name', 'legacy.test.');
});

it('flushes an external node cache through its driver', function () {
    fakePdns();
    $node = externalNode();

    apiAs(userWithRole(Role::Operator), ['nodes:write'])->postJson("/api/v1/nodes/{$node['id']}/cache/flush", ['domain' => 'www.corp.test'])->assertAccepted();

    Http::assertSent(fn (Request $r): bool => $r->method() === 'PUT' && $r->url() === EXT_PDNS.'/cache/flush?domain=www.corp.test.');
});

it('skips a delayed zone removal when the node is linked again to a zone of that name', function () {
    fakePdns();
    $node = externalNode();
    $zone = apiZone();
    NodeZoneSync::query()->create(['node_id' => $node['id'], 'zone_id' => $zone['id'], 'status' => 'synced']);

    DeleteZoneFromDriverJob::dispatch($node['id'], 'Corp.Test', 'native');
    Http::assertNotSent(fn (Request $r): bool => $r->method() === 'DELETE');

    NodeZoneSync::query()->where('node_id', $node['id'])->delete();
    DeleteZoneFromDriverJob::dispatch($node['id'], 'corp.test.', 'native');
    $deletes = fn () => Http::recorded(fn (Request $r): bool => $r->method() === 'DELETE' && $r->url() === EXT_PDNS.'/zones/corp.test.');
    expect($deletes())->toHaveCount(1);

    // Deleting a linked zone still removes it from the server (the job runs after the zone row is gone).
    NodeZoneSync::query()->create(['node_id' => $node['id'], 'zone_id' => $zone['id'], 'status' => 'synced']);
    apiAs(userWithRole(Role::Admin), ['zones:write'])->deleteJson('/api/v1/zones/corp.test')->assertNoContent();
    expect($deletes())->toHaveCount(2);
});

it('needs zones.manage on a zone to link it (zones.view is not enough)', function () {
    fakePdns();
    $zone = apiZone();
    $cluster = Cluster::query()->create(['name' => 'ext']);
    $node = Node::query()->create(['name' => 'pdns2.corp', 'role' => 'secondary', 'cluster_id' => $cluster->id, 'driver_type' => 'powerdns-auth',
        'sync_mode' => 'managed', 'endpoint' => 'http://pdns.ext:8081', 'credentials_encrypted' => ['api_key' => 'k', 'server_id' => 'localhost']]);

    // Operator of the node's cluster; the zone only through a viewer team.
    $user = User::factory()->create();
    $nodesTeam = Team::query()->create(['name' => 'nodes']);
    $nodesTeam->users()->attach($user->id, ['role' => Role::Operator->value]);
    $nodesTeam->teamScopes()->create(['scope_type' => 'cluster', 'scope_id' => $cluster->id]);
    $zoneTeam = Team::query()->create(['name' => 'zone']);
    $zoneTeam->users()->attach($user->id, ['role' => Role::Viewer->value]);
    $zoneTeam->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => $zone['id']]);

    apiAs($user, ['nodes:read', 'nodes:write'])->putJson("/api/v1/nodes/{$node->id}/zones", ['zones' => ['corp.test']])->assertJsonValidationErrors('zones.0');
    expect(NodeZoneSync::query()->where('node_id', $node->id)->exists())->toBeFalse();

    $zoneTeam->users()->updateExistingPivot($user->id, ['role' => Role::Operator->value]);
    apiAs($user, ['nodes:read', 'nodes:write'])->putJson("/api/v1/nodes/{$node->id}/zones", ['zones' => ['corp.test']])->assertOk()->assertJsonCount(1, 'data');
});

it('refuses driver endpoints with userinfo or link-local/metadata hosts, at validation and before connecting', function () {
    Http::fake();
    $api = apiAs(userWithRole(Role::Admin), ['nodes:read', 'nodes:write']);
    $node = fn (string $endpoint) => ['name' => 'x', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'managed', 'endpoint' => $endpoint, 'credentials' => ['api_key' => 'k']];

    foreach (['http://169.254.169.254/', 'http://[fe80::1]:8081', 'http://[fd00:ec2::254]/', 'http://[::ffff:169.254.169.254]/', 'http://admin:pw@pdns.ext:8081'] as $endpoint) {
        $api->postJson('/api/v1/nodes', $node($endpoint))->assertJsonValidationErrors('endpoint');
    }
    // Internal servers are the normal case.
    expect(DriverHttp::endpointError('http://10.0.0.5:8081'))->toBeNull()->and(DriverHttp::endpointError('http://[::1]:8081'))->toBeNull();

    // Endpoint changed behind the validation: refused right before connecting.
    $stored = Node::query()->create(['name' => 'meta', 'role' => 'secondary', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'managed',
        'endpoint' => 'http://169.254.169.254', 'credentials_encrypted' => ['api_key' => 'k', 'server_id' => 'localhost']]);
    expect(fn () => app(NodeDriver::class)->for($stored)->getHealthMetrics())->toThrow(DriverException::class, 'link-local');
    Http::assertNothingSent();
});

it('shows the DS and sync warnings of external engines on the zone page and in the node API', function () {
    $node = Node::query()->create(['name' => 'pdns1.corp', 'role' => 'external', 'driver_type' => 'powerdns-auth', 'sync_mode' => 'managed']);
    $zone = apiZone();
    NodeZoneSync::query()->create(['node_id' => $node->id, 'zone_id' => $zone['id'], 'status' => 'synced',
        'details' => ['ds' => ['corp.test. IN DS 1 13 2 ABCD'], 'warnings' => ['MX not supported']]]);

    $this->actingAs(userWithRole(Role::Viewer))->get("/zones/{$zone['id']}")->assertOk()
        ->assertInertia(fn ($page) => $page->where('dnssec.external', [['node' => 'pdns1.corp', 'ds' => ['corp.test. IN DS 1 13 2 ABCD']]]));
    apiAs(userWithRole(Role::Viewer), ['nodes:read'])->getJson("/api/v1/nodes/{$node->id}")->assertOk()
        ->assertJsonPath('data.zones.0.warnings', ['MX not supported'])->assertJsonPath('data.zones.0.ds', ['corp.test. IN DS 1 13 2 ABCD']);

    // Team member without a scope on the node's cluster: no DS from nodes they cannot see.
    $member = User::factory()->create();
    $team = Team::query()->create(['name' => 'zone-only']);
    $team->users()->attach($member->id, ['role' => Role::Viewer->value]);
    $team->teamScopes()->create(['scope_type' => 'zone', 'scope_id' => $zone['id']]);
    $this->actingAs($member)->get("/zones/{$zone['id']}")->assertOk()->assertInertia(fn ($page) => $page->where('dnssec.external', []));
});
