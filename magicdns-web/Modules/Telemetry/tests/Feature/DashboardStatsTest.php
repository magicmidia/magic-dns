<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Enums\Role;
use Modules\Nodes\Models\Node;
use Modules\Telemetry\Jobs\AggregateQueryStatsJob;
use Modules\Telemetry\Support\DashboardStats;

function statsRow(string $nodeId, string $bucket, array $row = []): void
{
    DB::table('query_stats_hourly')->insert([
        'id' => strtolower((string) Str::ulid()), 'bucket' => CarbonImmutable::parse($bucket, 'UTC'), 'node_id' => $nodeId,
        'total' => 100, 'blocked' => 10, 'cache' => 40, 'upstream' => 40, 'auth' => 10, 'rewrite' => 0, 'errors' => 5, 'refused' => 2, 'bogus' => 1,
        'latency_p50' => 100, 'latency_p95' => 900, 'latency_p99' => 2000,
        ...$row,
        ...array_map(fn ($v) => json_encode((object) $v), [
            'by_rcode' => $row['by_rcode'] ?? ['NOERROR' => 95, 'NXDOMAIN' => 5], 'by_protocol' => $row['by_protocol'] ?? ['udp' => 100],
            'by_qtype' => $row['by_qtype'] ?? ['A' => 100], 'top_names' => $row['top_names'] ?? ['a.example.' => 60, 'b.example.' => 40],
            'top_clients' => $row['top_clients'] ?? ['10.0.0.1' => 100], 'top_blocked' => $row['top_blocked'] ?? ['ads.example.' => 10],
        ]),
    ]);
}

beforeEach(function () {
    $this->travelTo(CarbonImmutable::parse('2027-05-10 12:30', 'UTC'));
    $this->node = Node::query()->create(['name' => 'ns1.dash', 'role' => 'secondary']);
});

it('rolls query_logs up per node-hour, idempotently', function () {
    $insert = fn (array $row) => DB::table('query_logs')->insert([
        'node_id' => $this->node->id, 'client_ip' => '10.0.0.9', 'qname' => 'x.example.', 'qtype' => 'A', 'rcode' => 'NOERROR',
        'protocol' => 'udp', 'source' => 'cache', 'latency_us' => 100, 'flags' => 0, ...$row, 'logged_at' => queryLogTime($row['logged_at'] ?? '2027-05-10 12:10'),
    ]);
    foreach (range(1, 9) as $i) {
        $insert(['latency_us' => $i * 100]);
    }
    $insert(['source' => 'blocked', 'qname' => 'ads.example.', 'rcode' => 'NXDOMAIN', 'protocol' => 'doh', 'latency_us' => 1000]);
    $insert(['logged_at' => '2027-05-10 11:59', 'rcode' => 'REFUSED', 'source' => 'auth']);

    AggregateQueryStatsJob::dispatchSync();
    AggregateQueryStatsJob::dispatchSync();

    $current = DB::table('query_stats_hourly')->where('bucket', CarbonImmutable::parse('2027-05-10 12:00', 'UTC'))->sole();
    expect((int) $current->total)->toBe(10)->and((int) $current->blocked)->toBe(1)->and((int) $current->errors)->toBe(1)
        ->and(json_decode($current->by_protocol, true))->toEqual(['udp' => 9, 'doh' => 1]) // MySQL JSON reorders keys; readers re-sort
        ->and(json_decode($current->top_blocked, true))->toBe(['ads.example.' => 1])
        ->and((int) $current->latency_p50)->toBe(500)->and((int) $current->latency_p95)->toBe(1000)
        ->and(DB::table('query_stats_hourly')->where('bucket', CarbonImmutable::parse('2027-05-10 11:00', 'UTC'))->value('refused'))->toEqual(1);
});

it('computes KPIs with variation, volume, distributions, security and tops from the hourly rollup only', function () {
    statsRow($this->node->id, '2027-05-10 11:00');
    statsRow($this->node->id, '2027-05-10 10:00', ['by_protocol' => ['doh' => 100]]);
    statsRow($this->node->id, '2027-05-09 10:00', ['total' => 50, 'blocked' => 25]); // previous 24 h
    statsRow($this->node->id, '2027-04-20 10:00', ['total' => 1000]); // inside 30 d only
    // A raw row is ignored: the Dashboard never reads query_logs.
    DB::table('query_logs')->insert(['node_id' => $this->node->id, 'qname' => 'raw.', 'qtype' => 'A', 'rcode' => 'NOERROR', 'protocol' => 'udp', 'source' => 'cache', 'latency_us' => 1, 'flags' => 0, 'logged_at' => queryLogTime(now())]);

    $day = new DashboardStats('24h');
    $kpis = $day->kpis();
    expect($kpis['queries']['value'])->toBe(200)->and($kpis['queries']['delta'])->toBe(300.0)
        ->and($kpis['blocked_percent']['value'])->toBe(10.0)->and($kpis['blocked_percent']['delta'])->toBe(-80.0)
        ->and($kpis['cache_hit_percent']['value'])->toBe(50.0)->and($kpis['latency_p95_us']['value'])->toBe(900)
        ->and($kpis['queries']['series'])->toHaveCount(25)
        ->and(array_sum(array_column($day->volume(), 'blocked')))->toBe(20)
        ->and($day->distributions()['protocol'])->toEqualCanonicalizing(['udp' => 100, 'doh' => 100])
        ->and($day->security())->toMatchArray(['refused' => 4, 'bogus' => 2])
        ->and($day->top()['names'][0])->toBe(['value' => 'a.example.', 'count' => 120]);

    expect((new DashboardStats('30d'))->kpis()['queries']['value'])->toBe(1250)
        ->and((new DashboardStats('7d'))->kpis()['queries']['series'])->toHaveCount(29);
});

it('reports state, facts, servers, topology and zone states', function () {
    $this->node->forceFill(['metrics' => ['qps' => 12.34, 'latency_p99_us' => 800, 'rrl_limited' => 7]])->save();
    Node::query()->create(['name' => 'ns2.dash', 'role' => 'secondary', 'status' => 'offline']);

    $stats = new DashboardStats('24h');
    expect($stats->status())->toMatchArray(['state' => 'degraded', 'reasons' => ['nodes_down']])
        ->and($stats->facts())->toMatchArray(['servers' => 2])
        ->and($stats->servers()[0])->toMatchArray(['name' => 'ns1.dash', 'qps' => 12.3, 'latency_p99_us' => 800])
        ->and($stats->topology()[0]['nodes'])->toHaveCount(2)
        ->and($stats->security()['rrl_limited'])->toBe(7)
        ->and($stats->zoneStates())->toBe(['synced' => 0, 'pending' => 0, 'failed' => 0, 'unassigned' => DB::table('zones')->where('type', '<>', 'catalog')->count()]);
});

it('lists expirations within 30 days, soonest first, and recent changes', function () {
    DB::table('tls_certificates')->insert(['id' => strtolower((string) Str::ulid()), 'name' => 'edge', 'source' => 'custom', 'domains' => '[]', 'not_after' => now()->addDays(5), 'status' => 'valid', 'created_at' => now(), 'updated_at' => now()]);
    DB::table('tls_certificates')->insert(['id' => strtolower((string) Str::ulid()), 'name' => 'far', 'source' => 'custom', 'domains' => '[]', 'not_after' => now()->addDays(90), 'status' => 'valid', 'created_at' => now(), 'updated_at' => now()]);
    $user = userWithRole(Role::Admin);
    $token = $user->createToken('ci', ['zones:read'], now()->addDays(2));
    activity()->causedBy($user)->log('dashboard test change');

    $stats = new DashboardStats('24h');
    expect(array_map(fn (array $e): array => [$e['kind'], $e['name'], $e['days']], $stats->expirations()))
        ->toBe([['token', 'ci', 2], ['certificate', 'edge', 5]])
        ->and($stats->changes()[0])->toMatchArray(['description' => 'dashboard test change', 'causer' => $user->name]);

    $this->actingAs($user)->get('/?period=7d')->assertInertia(fn ($page) => $page
        ->where('dashboard.period', '7d')->has('dashboard.expirations', 2)->has('dashboard.attention.incidents'));
    expect($token->accessToken->exists)->toBeTrue();
});
