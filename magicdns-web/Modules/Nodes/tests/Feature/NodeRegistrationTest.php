<?php

declare(strict_types=1);

use Illuminate\Testing\TestResponse;
use Modules\Core\Enums\Role;
use Modules\Nodes\Actions\IssueRegistrationTokenAction;
use Modules\Nodes\Jobs\ReconcileNodeStateJob;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeRegistrationToken;
use Modules\Nodes\Models\NodeZoneSync;
use Modules\Nodes\States\Degraded;
use Modules\Nodes\States\Isolated;
use Modules\Nodes\States\Maintenance;
use Modules\Nodes\States\Offline;
use Modules\Nodes\States\Online;
use Modules\Nodes\Support\Der;
use Modules\Zones\Models\Zone;
use Spatie\Activitylog\Models\Activity;

const INTERNAL_SECRET = 'test-secret-test-secret-test-secret!!';

beforeEach(fn () => config(['services.magicdns_internal.secret' => INTERNAL_SECRET]));

/**
 * POST to the internal API signed like magic-dns-gateway does (docs/07 §1).
 *
 * @param  array<string, mixed>  $body
 */
function signedPost(string $path, array $body, ?int $timestamp = null, string $secret = INTERNAL_SECRET): TestResponse
{
    $timestamp ??= time();
    $raw = json_encode($body, JSON_THROW_ON_ERROR);

    return test()->call('POST', $path, [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_MAGICDNS_TIMESTAMP' => (string) $timestamp,
        'HTTP_X_MAGICDNS_SIGNATURE' => hash_hmac('sha256', "{$timestamp}\nPOST\n{$path}\n{$raw}", $secret),
    ], $raw);
}

function csrPem(): string
{
    // Windows PHP builds may lack openssl.cnf; a minimal config is enough for CSR creation.
    $config = ['config' => tap(tempnam(sys_get_temp_dir(), 'cnf'), fn (string $f) => file_put_contents($f, "[req]\ndistinguished_name=dn\n[dn]\n"))];
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'] + $config);
    openssl_csr_export(openssl_csr_new(['commonName' => 'whatever-the-node-says'], $key, ['digest_alg' => 'sha256'] + $config), $pem);

    return $pem;
}

function registerNode(string $name = 'edge-1'): TestResponse
{
    $token = app(IssueRegistrationTokenAction::class)->handle(null, null)['token'];

    return signedPost('/internal/v1/nodes/register', ['token' => $token, 'name' => $name, 'csr_pem' => csrPem(), 'version' => '0.3.0']);
}

it('registers a node and issues a CA-signed client certificate with CN = node id', function () {
    $response = registerNode()->assertOk();
    $node = Node::query()->sole();
    $certificate = openssl_x509_parse($response->json('certificate_pem'));

    expect($response->json('node_id'))->toBe($node->id)
        ->and($node->status)->toBeInstanceOf(Online::class)
        ->and($certificate['subject']['CN'])->toBe($node->id)
        ->and($certificate['extensions']['subjectAltName'])->toBe('DNS:edge-1')
        ->and($certificate['extensions']['extendedKeyUsage'])->toBe('TLS Web Client Authentication')
        ->and($certificate['validTo_time_t'] - time())->toBeGreaterThan(29 * 86400)->toBeLessThanOrEqual(30 * 86400)
        ->and(openssl_x509_verify($response->json('certificate_pem'), $response->json('ca_pem')))->toBe(1)
        ->and(NodeRegistrationToken::query()->sole()->node_id)->toBe($node->id);
});

it('rejects used, expired and unknown tokens with 401', function () {
    $issued = app(IssueRegistrationTokenAction::class)->handle(null, null);
    $body = fn (string $name) => ['token' => $issued['token'], 'name' => $name, 'csr_pem' => csrPem(), 'version' => '0.3.0'];

    signedPost('/internal/v1/nodes/register', $body('edge-1'))->assertOk();
    signedPost('/internal/v1/nodes/register', $body('edge-2'))->assertUnauthorized();

    $expired = app(IssueRegistrationTokenAction::class)->handle(null, null)['token'];
    $this->travel(16)->minutes();
    signedPost('/internal/v1/nodes/register', ['token' => $expired] + $body('edge-3'))->assertUnauthorized();
    signedPost('/internal/v1/nodes/register', ['token' => 'nope'] + $body('edge-4'))->assertUnauthorized();

    expect(Node::query()->count())->toBe(1);
});

it('rejects a CSR whose signature does not verify and keeps the token usable', function () {
    $token = app(IssueRegistrationTokenAction::class)->handle(null, null)['token'];
    $der = Der::fromPem(csrPem());
    $der[-1] = chr(ord($der[-1]) ^ 1); // last byte belongs to the ECDSA signature
    $tampered = Der::toPem($der, 'CERTIFICATE REQUEST');

    signedPost('/internal/v1/nodes/register', ['token' => $token, 'name' => 'edge-1', 'csr_pem' => $tampered, 'version' => '0.3.0'])
        ->assertUnprocessable();

    expect(Node::query()->count())->toBe(0)
        ->and(NodeRegistrationToken::query()->sole()->used_at)->toBeNull();
});

it('rejects bad signatures and stale timestamps', function () {
    $body = ['token' => 'x', 'name' => 'edge-1', 'csr_pem' => 'x', 'version' => '1'];

    signedPost('/internal/v1/nodes/register', $body, secret: 'wrong-secret-wrong-secret-wrong-secret')->assertUnauthorized();
    signedPost('/internal/v1/nodes/register', $body, timestamp: time() - 120)->assertUnauthorized();
    $this->postJson('/internal/v1/nodes/register', $body)->assertUnauthorized();
});

it('records heartbeats into node_zone_sync and refuses renewal of isolated nodes', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ]);
    $zone = Zone::query()->sole();
    $nodeId = registerNode()->json('node_id');
    $node = Node::query()->findOrFail($nodeId);
    $node->status->transitionTo(Offline::class);

    signedPost("/internal/v1/nodes/{$nodeId}/heartbeat", [
        'version' => '0.3.1', 'uptime_seconds' => 10, 'zones' => [['zone_id' => $zone->id, 'serial' => $zone->serial]],
    ])->assertOk()->assertJson(['status' => 'online']);

    $sync = $node->zoneSyncs()->sole();
    expect($sync->status->value)->toBe('synced')->and($sync->synced_serial)->toBe($zone->serial)
        ->and($node->fresh()->version)->toBe('0.3.1');

    signedPost("/internal/v1/nodes/{$nodeId}/heartbeat", ['version' => '0.3.1', 'zones' => []])->assertOk();
    expect($node->zoneSyncs()->sole()->status->value)->toBe('syncing');

    $this->post("/nodes/{$nodeId}/isolate")->assertRedirect();
    signedPost("/internal/v1/nodes/{$nodeId}/renew", ['csr_pem' => csrPem()])->assertStatus(409);
    signedPost('/internal/v1/nodes/01JZZZZZZZZZZZZZZZZZZZZZZZ/heartbeat', ['version' => '1', 'zones' => []])->assertNotFound();

    expect($node->fresh()->status)->toBeInstanceOf(Isolated::class);
});

it('reconciles node state from heartbeats and zone lag', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ]);
    $zone = Zone::query()->sole();
    $silent = Node::query()->findOrFail(registerNode('silent')->json('node_id'));
    $lagging = Node::query()->findOrFail(registerNode('lagging')->json('node_id'));

    $this->travel(3)->minutes();
    signedPost("/internal/v1/nodes/{$lagging->id}/heartbeat", ['version' => '1', 'zones' => []])->assertOk();
    (new ReconcileNodeStateJob)->handle();

    expect($silent->fresh()->status)->toBeInstanceOf(Offline::class)
        ->and($lagging->fresh()->status)->toBeInstanceOf(Degraded::class);

    signedPost("/internal/v1/nodes/{$lagging->id}/heartbeat", ['version' => '1', 'zones' => [['zone_id' => $zone->id, 'serial' => $zone->serial]]]);
    (new ReconcileNodeStateJob)->handle();
    (new ReconcileNodeStateJob)->handle();

    expect($lagging->fresh()->status)->toBeInstanceOf(Online::class);
});

it('issues the gateway certificate for server and client auth', function () {
    $response = signedPost('/internal/v1/certificates/gateway', ['csr_pem' => csrPem(), 'hostnames' => ['gw.corp.test', '10.0.0.5']])->assertOk();
    $certificate = openssl_x509_parse($response->json('certificate_pem'));

    expect($certificate['subject']['CN'])->toBe('magic-dns-gateway')
        ->and($certificate['extensions']['subjectAltName'])->toBe('DNS:gw.corp.test, DNS:localhost, IP Address:10.0.0.5, IP Address:127.0.0.1')
        ->and($certificate['extensions']['extendedKeyUsage'])->toBe('TLS Web Server Authentication, TLS Web Client Authentication')
        ->and($certificate['validTo_time_t'] - time())->toBeGreaterThan(364 * 86400)->toBeLessThanOrEqual(365 * 86400)
        ->and(openssl_x509_verify($response->json('certificate_pem'), $response->json('ca_pem')))->toBe(1);
});

it('notifies the gateway on zone changes and resync without errors', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ])->assertSessionHasNoErrors();
    $nodeId = registerNode()->json('node_id');

    $this->post("/nodes/{$nodeId}/resync")->assertRedirect()->assertSessionHas('success');
    $this->delete('/zones/'.Zone::query()->sole()->id)->assertRedirect();
});

it('stores heartbeat cache stats, rejects malformed ones and clears them when absent', function () {
    $nodeId = registerNode()->json('node_id');
    $path = "/internal/v1/nodes/{$nodeId}/heartbeat";
    $cache = ['recursion_enabled' => true, 'entries' => 12, 'hits' => 30, 'misses' => 10];

    signedPost($path, ['version' => '1', 'zones' => [], 'cache' => $cache])->assertOk();
    expect(Node::query()->findOrFail($nodeId)->cacheSummary())->toBe($cache + ['hit_ratio' => 0.75]);

    signedPost($path, ['version' => '1', 'zones' => [], 'cache' => ['entries' => 1]])->assertUnprocessable();
    signedPost($path, ['version' => '1', 'zones' => [], 'cache' => ['hits' => 'x'] + $cache])->assertUnprocessable();
    signedPost($path, ['version' => '1', 'zones' => [], 'cache' => ['extra' => 1] + $cache])->assertUnprocessable();

    signedPost($path, ['version' => '1', 'zones' => []])->assertOk();
    expect(Node::query()->findOrFail($nodeId)->cache_stats)->toBeNull();
});

it('requests a cache flush for a whole node or a normalized domain', function () {
    $nodeId = registerNode()->json('node_id');

    $this->actingAs(userWithRole(Role::Viewer))->post("/nodes/{$nodeId}/cache/flush")->assertForbidden();
    $this->actingAs(userWithRole(Role::Operator));
    $this->post("/nodes/{$nodeId}/cache/flush")->assertRedirect()->assertSessionHas('success');
    $this->post("/nodes/{$nodeId}/cache/flush", ['domain' => 'WWW.Corp.Test'])->assertSessionHasNoErrors();
    $this->post("/nodes/{$nodeId}/cache/flush", ['domain' => 'bad..name'])->assertSessionHasErrors('domain');

    expect(Activity::query()->where('description', 'cache flush requested')->get()->pluck('properties.domain')->all())
        ->toEqualCanonicalizing([null, 'www.corp.test.']);
});

it('lets viewers see the topology but not issue registration tokens', function () {
    $viewer = userWithRole(Role::Viewer);

    $this->actingAs($viewer)->get('/topology')->assertOk()->assertInertia(fn ($page) => $page->component('Nodes::Topology', false)); // finder does not resolve 'Module::Page'
    $this->actingAs($viewer)->post('/nodes/tokens', ['name' => 'edge-1'])->assertForbidden();
    $this->actingAs(userWithRole(Role::Operator))->post('/nodes/tokens', ['name' => 'edge-1'])->assertRedirect();

    expect(NodeRegistrationToken::query()->sole()->name)->toBe('edge-1');
});

it('deletes a node with its zone sync rows so the name can register again', function () {
    $this->actingAs(userWithRole(Role::Admin))->post('/zones', [
        'name' => 'corp.test', 'soa_primary_ns' => 'ns1.corp.test', 'soa_admin_email' => 'hostmaster@corp.test',
    ]);
    $zone = Zone::query()->sole();
    $nodeId = registerNode()->json('node_id');
    signedPost("/internal/v1/nodes/{$nodeId}/heartbeat", ['version' => '1', 'zones' => [['zone_id' => $zone->id, 'serial' => $zone->serial]]])->assertOk();

    $this->actingAs(userWithRole(Role::Viewer))->delete("/nodes/{$nodeId}")->assertForbidden();
    $this->actingAs(userWithRole(Role::Operator))->delete("/nodes/{$nodeId}")->assertRedirect()->assertSessionHas('success');

    expect(Node::query()->find($nodeId))->toBeNull()
        ->and(NodeZoneSync::query()->count())->toBe(0);
    registerNode()->assertOk();
});

it('moves a node into maintenance and back, refusing invalid transitions with 409', function () {
    $nodeId = registerNode()->json('node_id');
    $this->actingAs(userWithRole(Role::Operator));

    $this->post("/nodes/{$nodeId}/maintenance")->assertRedirect();
    expect(Node::query()->findOrFail($nodeId)->status)->toBeInstanceOf(Maintenance::class);

    $this->post("/nodes/{$nodeId}/maintenance")->assertStatus(409);
    $this->post("/nodes/{$nodeId}/isolate")->assertStatus(409);
    signedPost("/internal/v1/nodes/{$nodeId}/heartbeat", ['version' => '1', 'zones' => []])->assertOk()->assertJson(['status' => 'maintenance']);

    $this->delete("/nodes/{$nodeId}/maintenance")->assertRedirect();
    expect(Node::query()->findOrFail($nodeId)->status)->toBeInstanceOf(Online::class);
    $this->delete("/nodes/{$nodeId}/maintenance")->assertStatus(409);
});

it('rate limits node registration to 10 per minute per IP', function () {
    $body = ['token' => 'nope', 'name' => 'edge-1', 'csr_pem' => 'x', 'version' => '1'];

    foreach (range(1, 10) as $_) {
        signedPost('/internal/v1/nodes/register', $body)->assertUnauthorized();
    }
    signedPost('/internal/v1/nodes/register', $body)->assertTooManyRequests();
    // Other internal routes use the separate 1200/min limiter.
    signedPost('/internal/v1/nodes/01JZZZZZZZZZZZZZZZZZZZZZZZ/heartbeat', ['version' => '1', 'zones' => []])->assertNotFound();
});

it('validates cluster anycast addresses and stores the default TTL', function () {
    $this->actingAs(userWithRole(Role::Operator));

    $this->post('/clusters', ['name' => 'edge', 'anycast_ipv4' => '2001:db8::1', 'anycast_ipv6' => '192.0.2.1'])
        ->assertSessionHasErrors(['anycast_ipv4', 'anycast_ipv6']);
    $this->post('/clusters', ['name' => 'edge', 'default_ttl' => 60, 'anycast_ipv4' => '192.0.2.53', 'anycast_ipv6' => '2001:db8::53'])
        ->assertSessionHasNoErrors();

    expect(Cluster::query()->sole()->only(['default_ttl', 'anycast_ipv4', 'anycast_ipv6']))
        ->toBe(['default_ttl' => 60, 'anycast_ipv4' => '192.0.2.53', 'anycast_ipv6' => '2001:db8::53']);
});

it('audits node state changes but not heartbeats (no empty "updated" entries)', function () {
    $node = Node::query()->create(['name' => 'ns9.edge.corp', 'role' => 'secondary', 'last_heartbeat_at' => now()]);
    $node->status->transitionTo(Online::class);
    $node->refresh()->update(['version' => '1.2.3', 'last_heartbeat_at' => now()->addSecond()]);
    $node->forceFill(['last_heartbeat_at' => now()->addSeconds(5)])->save();

    $updates = Activity::query()->where('subject_id', $node->id)->where('event', 'updated')->get();
    expect($updates)->toHaveCount(1)
        // toEqual: MySQL JSON does not keep key order.
        ->and($updates->first()->attribute_changes?->toArray())->toEqual(['attributes' => ['status' => 'online'], 'old' => ['status' => 'pending']]);
});
