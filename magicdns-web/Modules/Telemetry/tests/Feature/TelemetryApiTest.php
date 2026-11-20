<?php

declare(strict_types=1);

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Permission;
use Modules\Core\Enums\Role;
use Modules\Core\Models\Team;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Nodes\States\Online;
use Modules\Telemetry\Models\Incident;

function apiIncident(?string $nodeId = null): Incident
{
    return Incident::query()->create([
        'severity' => 'warn', 'category' => 'sync_failed', 'title' => 'Zone corp.test. out of sync', 'node_id' => $nodeId,
        'fingerprint' => 'sync_failed:'.$nodeId, 'last_seen_at' => now(),
    ]);
}

it('serves Prometheus metrics only with the configured bearer token', function () {
    $this->get('/metrics')->assertNotFound();

    config(['telemetry.metrics_token' => 'scrape-secret']);
    $this->get('/metrics')->assertUnauthorized();
    $this->withToken('wrong')->get('/metrics')->assertUnauthorized();

    apiIncident();
    DB::table('query_logs')->insert([
        'logged_at' => now()->toIso8601ZuluString(), 'node_id' => str_repeat('0', 26), 'client_ip' => '10.0.0.1', 'qname' => 'a.example.',
        'qtype' => 'A', 'rcode' => 'NXDOMAIN', 'protocol' => 'udp', 'source' => 'upstream', 'latency_us' => 10,
    ]);

    $response = $this->withToken('scrape-secret')->get('/metrics')->assertOk();
    expect($response->headers->get('Content-Type'))->toStartWith('text/plain; version=0.0.4')
        ->and($response->getContent())->toContain('# TYPE magicdns_incidents_open gauge')
        ->toContain('magicdns_incidents_open{severity="warn"} 1')
        ->toContain('magicdns_nodes{state="online"} 0')
        ->toContain('magicdns_logged_queries_5m{source="upstream",rcode="NXDOMAIN"} 1');
});

it('exposes logs and incidents over API v1 with token abilities and RBAC', function () {
    $incident = apiIncident();
    DB::table('query_logs')->insert([
        'logged_at' => now()->toIso8601ZuluString(), 'node_id' => str_repeat('0', 26), 'client_ip' => '2001:db8::5', 'qname' => 'b.example.',
        'qtype' => 'AAAA', 'rcode' => 'NOERROR', 'protocol' => 'tcp', 'source' => 'auth', 'latency_us' => 10,
    ]);

    $this->getJson('/api/v1/logs')->assertUnauthorized();
    apiAs(userWithRole(Role::Admin), ['zones:read'])->getJson('/api/v1/logs')->assertForbidden();

    $viewer = apiAs(userWithRole(Role::Viewer), ['logs:read', 'incidents:read', 'incidents:write']);
    $viewer->getJson('/api/v1/logs?client=2001:db8::/32&protocol=tcp')->assertOk()
        ->assertJsonPath('data.0.qname', 'b.example.')->assertJsonPath('meta.next_cursor', null);
    $viewer->getJson('/api/v1/logs?client=nope')->assertUnprocessable()->assertJsonValidationErrors('client');
    $viewer->getJson('/api/v1/incidents?filter[status]=open')->assertOk()->assertJsonPath('data.0.id', $incident->id);
    // Viewers hold telemetry.view but not incidents.manage.
    $viewer->postJson("/api/v1/incidents/{$incident->id}/ack")->assertForbidden();

    $operator = apiAs(userWithRole(Role::Operator), ['incidents:read', 'incidents:write']);
    $operator->postJson("/api/v1/incidents/{$incident->id}/ack")->assertOk()->assertJsonPath('data.status', 'acknowledged');
    $operator->postJson("/api/v1/incidents/{$incident->id}/ack")->assertStatus(409);
    $operator->postJson("/api/v1/incidents/{$incident->id}/resolve", ['note' => 'Fixed the forwarder'])->assertOk()
        ->assertJsonPath('data.status', 'resolved')
        ->assertJsonPath('data.events.1.type', 'resolved')
        ->assertJsonPath('data.events.1.message', 'Fixed the forwarder');
    $operator->getJson('/api/v1/incidents?filter[status]=open')->assertOk()->assertJsonCount(0, 'data');
});

it('renders the Overview, Query Logs and Incident Center and runs node quick actions from an incident', function () {
    $node = Node::query()->create(['name' => 'ns9.edge.corp', 'role' => 'secondary', 'last_heartbeat_at' => now()]);
    $node->status->transitionTo(Online::class);
    $incident = apiIncident($node->id);
    $this->actingAs(userWithRole(Role::Operator));

    $this->get('/?window=15m')->assertOk()->assertInertia(fn ($page) => $page->component('Telemetry::Overview', false)
        ->where('window', '15m')->where('kpis.incidents.warn', 1)->where('openIncidents', 1)->has('series'));
    $this->get('/logs?domain=*.example')->assertOk()->assertInertia(fn ($page) => $page->component('Telemetry::QueryLogs', false)
        ->where('filters.domain', '*.example'));
    $this->get("/incidents?selected={$incident->id}")->assertOk()->assertInertia(fn ($page) => $page->component('Telemetry::Incidents', false)
        ->where('selected.id', $incident->id)->where('can.nodes', true));

    $this->post("/incidents/{$incident->id}/node/resync")->assertRedirect();
    $this->post("/incidents/{$incident->id}/node/isolate")->assertRedirect();
    $this->post("/incidents/{$incident->id}/comments", ['message' => 'Looking'])->assertRedirect();

    expect($node->fresh()->status->getValue())->toBe('isolated')
        ->and($incident->events()->pluck('type')->map->value->all())->toBe(['action', 'action', 'comment']);

    // Viewer: reads, never acts.
    $this->actingAs(userWithRole(Role::Viewer))->post("/incidents/{$incident->id}/ack")->assertForbidden();
});

it('runs incident node actions only on nodes the user may manage (team scope)', function () {
    $edge = Node::query()->create(['name' => 'ns1.edge', 'role' => 'secondary', 'cluster_id' => Cluster::query()->create(['name' => 'edge'])->id]);
    $core = Node::query()->create(['name' => 'ns1.core', 'role' => 'secondary', 'cluster_id' => Cluster::query()->create(['name' => 'core'])->id]);
    $user = tap(User::factory()->create(), fn (User $u) => $u->givePermissionTo(Permission::IncidentsManage->value));
    $team = Team::query()->create(['name' => 'noc']);
    $team->users()->attach($user->id, ['role' => Role::Operator->value]);
    $team->teamScopes()->create(['scope_type' => 'cluster', 'scope_id' => $edge->cluster_id]);
    $this->actingAs($user);

    $outside = apiIncident($core->id);
    $this->post("/incidents/{$outside->id}/node/resync")->assertForbidden();
    expect($outside->events()->count())->toBe(0);

    $this->post('/incidents/'.apiIncident($edge->id)->id.'/node/resync')->assertRedirect();
});
