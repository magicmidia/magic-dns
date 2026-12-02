<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Nodes\Models\Cluster;
use Modules\Nodes\Models\Node;
use Modules\Telemetry\Support\OverviewKpis;

it('serves KPIs with 24 h variation (null without baseline), narrowed to a cluster', function () {
    $this->travelTo(CarbonImmutable::parse('2026-12-02 10:00:00', 'UTC'));
    $edge = Cluster::query()->create(['name' => 'edge']);
    $node = Node::query()->create(['name' => 'ns1.kpi', 'role' => 'secondary', 'cluster_id' => $edge->id]);
    $other = Node::query()->create(['name' => 'ns2.kpi', 'role' => 'secondary']);
    $row = fn (string $nodeId, DateTimeInterface $at): array => [
        'logged_at' => CarbonImmutable::instance($at)->utc()->format('Y-m-d H:i:s.u'), 'node_id' => $nodeId, 'client_ip' => '10.0.0.1', 'qname' => 'a.test.',
        'qtype' => 'A', 'rcode' => 'NOERROR', 'protocol' => 'udp', 'source' => 'auth', 'latency_us' => 100, 'matched_rule' => null, 'flags' => 0,
    ];
    DB::table('query_logs')->insert([...array_fill(0, 6, $row($node->id, now()->subSeconds(20))), $row($other->id, now()->subSeconds(20))]);
    DB::table('query_logs')->insert(array_fill(0, 3, $row($node->id, now()->subDay()->subSeconds(20))));

    $api = apiAs(userWithRole(Role::Admin), ['incidents:read']);
    $api->getJson('/api/v1/overview')->assertOk()->assertJsonPath('data.kpis.qps', round(7 / 60, 1))->assertJsonPath('data.alerts', []);
    $kpis = $api->getJson('/api/v1/overview?filter[cluster]='.$edge->id)->assertOk()->json('data.kpis');

    expect($kpis['nodes'])->toHaveCount(1)
        ->and($kpis['delta']['qps'])->toEqual(100.0)
        ->and($kpis['delta']['cache_hit'])->toBeNull()
        ->and(OverviewKpis::change(5, 0))->toBeNull();
});

it('serves the TUI remote fields: version, aggregated node metrics and filters by node name', function () {
    Node::query()->create(['name' => 'ns1.tui', 'role' => 'secondary', 'metrics' => ['qps' => 10.5, 'qps_ipv4' => 8, 'latency_p99_us' => 900, 'io_backend' => 'epoll']]);
    $b = Node::query()->create(['name' => 'ns2.tui', 'role' => 'secondary', 'metrics' => ['qps' => 4.5, 'qps_ipv4' => 2, 'latency_p99_us' => 1500, 'io_backend' => 'io_uring']]);
    $api = apiAs(userWithRole(Role::Admin), ['incidents:read', 'logs:read']);

    $data = $api->getJson('/api/v1/overview')->assertOk()->json('data');
    expect($data)->toHaveKeys(['version', 'cluster', 'cache_hit_ratio'])
        ->and($data['metrics'])->toMatchArray(['nodes' => 2, 'qps' => 15.0, 'qps_ipv4' => 10.0, 'latency_p99_us' => 1500, 'io_backend' => null]);
    expect($api->getJson('/api/v1/overview?filter[node]=ns2.tui')->json('data.metrics'))
        ->toMatchArray(['nodes' => 1, 'qps' => 4.5, 'io_backend' => 'io_uring']);

    $api->getJson('/api/v1/incidents?filter[node_id]=ns2.tui')->assertOk();
    $api->getJson('/api/v1/logs?node=ns2.tui')->assertOk();
    $api->getJson('/api/v1/logs?node=nope.tui')->assertUnprocessable();
    expect($b->id)->toBeString();
});
