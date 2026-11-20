<?php

declare(strict_types=1);

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Modules\Core\Enums\Role;
use Modules\Nodes\Jobs\PollDriverHealthJob;
use Modules\Nodes\Jobs\PushZoneToDriverJob;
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

it('imports zones from the server with warnings and links them', function () {
    fakePdns(extra: [
        EXT_PDNS.'/zones' => Http::response([['name' => 'legacy.test.', 'kind' => 'Native']]),
        EXT_PDNS.'/zones/legacy.test.' => Http::response(['name' => 'legacy.test.', 'kind' => 'Native', 'serial' => 5, 'soa_edit_api' => '', 'rrsets' => [
            ['name' => 'legacy.test.', 'type' => 'SOA', 'ttl' => 300, 'records' => [['content' => 'ns1.legacy.test. hostmaster.legacy.test. 5 3600 600 1209600 300']]],
            ['name' => 'legacy.test.', 'type' => 'NS', 'ttl' => 300, 'records' => [['content' => 'ns1.legacy.test.'], ['content' => 'ns2.legacy.test.']]],
            ['name' => 'www.legacy.test.', 'type' => 'A', 'ttl' => 300, 'records' => [['content' => '192.0.2.7'], ['content' => '999.1.1.1']]],
            ['name' => 'legacy.test.', 'type' => 'CAA', 'ttl' => 300, 'records' => [['content' => '0 issue "x"']]],
        ]]),
    ]);
    $node = externalNode();
    $api = apiAs(userWithRole(Role::Admin), ['nodes:write', 'zones:write']);

    $api->postJson("/api/v1/nodes/{$node['id']}/import", ['dry_run' => true])->assertOk()
        ->assertJsonPath('data.0', ['name' => 'legacy.test.', 'type' => 'native', 'serial' => 5, 'records' => 4, 'warnings' => [__(':type records at :name were skipped (type not supported by MagicDNS).', ['type' => 'CAA', 'name' => 'legacy.test.'])], 'exists' => false]);

    $result = $api->postJson("/api/v1/nodes/{$node['id']}/import", ['link' => true])->assertOk()->json('data');

    expect($result['created'][0])->toMatchArray(['name' => 'legacy.test.', 'imported' => 3])
        ->and($result['created'][0]['warnings'])->toHaveCount(2)
        ->and(DB::table('records')->join('zones', 'zones.id', '=', 'records.zone_id')->where('zones.name', 'legacy.test.')->where('records.type', 'NS')->count())->toBe(2)
        ->and(NodeZoneSync::query()->where('node_id', $node['id'])->count())->toBe(1);

    $api->postJson("/api/v1/nodes/{$node['id']}/import", [])->assertOk()->assertJsonPath('data.skipped.0.name', 'legacy.test.');
});

it('flushes an external node cache through its driver', function () {
    fakePdns();
    $node = externalNode();

    apiAs(userWithRole(Role::Operator), ['nodes:write'])->postJson("/api/v1/nodes/{$node['id']}/cache/flush", ['domain' => 'www.corp.test'])->assertAccepted();

    Http::assertSent(fn (Request $r): bool => $r->method() === 'PUT' && $r->url() === EXT_PDNS.'/cache/flush?domain=www.corp.test.');
});
