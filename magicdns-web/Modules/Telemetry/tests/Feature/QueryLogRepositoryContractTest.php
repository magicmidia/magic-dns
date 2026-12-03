<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Repositories\SqlQueryLogRepository;
use Modules\Telemetry\Repositories\TimescaleQueryLogRepository;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * One contract for every query log store (docs/16 C9): the Control Plane database and TimescaleDB. The Timescale
 * case runs only when TIMESCALE_URL reaches a server (profile `timescale` of deploy/dev/drivers.compose.yaml, CI job).
 */
dataset('query log stores', [
    'control plane' => fn (): QueryLogRepository => new SqlQueryLogRepository,
    'timescale' => function (): QueryLogRepository {
        if (! env('TIMESCALE_URL')) {
            test()->markTestSkipped('TIMESCALE_URL not set.');
        }
        config(['database.connections.timescale.url' => env('TIMESCALE_URL')]);
        Artisan::call('magicdns:timescale:install');
        DB::connection(TimescaleQueryLogRepository::CONNECTION)->table('query_logs')->truncate();

        return new TimescaleQueryLogRepository;
    },
]);

/**
 * @return array<string, mixed>
 */
function contractRow(array $row = []): array
{
    return [
        'logged_at' => '2026-11-20T10:00:10.000001Z', 'node_id' => str_repeat('0', 26), 'client_ip' => '192.168.10.5',
        'qname' => 'example.com.', 'qtype' => 'A', 'rcode' => 'NOERROR', 'protocol' => 'udp', 'source' => 'cache',
        'latency_us' => 120, 'matched_rule' => null, 'flags' => 0, 'answers' => [], 'ede_code' => null, ...$row,
    ];
}

it('stores and returns answers and the EDE code, escaped', function (QueryLogRepository $repo) {
    $answers = ['192.0.2.1', 'with "quotes", comma', 'back\\slash'];

    expect($repo->ingest([
        contractRow(['answers' => $answers, 'ede_code' => 15]),
        contractRow(['logged_at' => '2026-11-20T10:00:09Z', 'client_ip' => '2001:db8::1', 'qname' => 'old.example.']),
    ]))->toBe(2);

    $rows = $repo->search(QueryLogFilters::none())['rows'];

    expect($rows)->toHaveCount(2)
        ->and($rows[0])->toMatchArray(['logged_at' => '2026-11-20T10:00:10.000001Z', 'answers' => $answers, 'ede_code' => 15, 'client_ip' => '192.168.10.5'])
        ->and($rows[1])->toMatchArray(['answers' => [], 'ede_code' => null, 'client_ip' => '2001:db8::1'])
        ->and(array_column($repo->search(QueryLogFilters::fromArray(['client' => '192.168.10.5']))['rows'], 'qname'))->toBe(['example.com.'])
        ->and($repo->tail(QueryLogFilters::none(), CarbonImmutable::parse('2026-11-20T10:00:09.5Z'))[0]['answers'])->toBe($answers);
})->with('query log stores');

it('aggregates totals and zero-filled buckets', function (QueryLogRepository $repo) {
    $this->travelTo(CarbonImmutable::parse('2026-11-20 10:00:30', 'UTC'));
    $repo->ingest([
        contractRow(),
        contractRow(['logged_at' => '2026-11-20T10:00:20Z', 'client_ip' => '2001:db8::1', 'source' => 'upstream', 'rcode' => 'NXDOMAIN']),
        contractRow(['logged_at' => '2026-11-20T09:58:10Z', 'source' => 'blocked', 'matched_rule' => 'list:01J']),
    ]);

    expect($repo->totals(now()->subMinute()))->toMatchArray(['total' => 2, 'ipv4' => 1, 'ipv6' => 1, 'cache' => 1, 'upstream' => 1, 'errors' => 1])
        ->and(array_column($repo->timeSeries(now()->subMinutes(3), now(), 60), 'total'))->toBe([0, 1, 0, 2])
        ->and($repo->topDomains(now()->subHour(), blockedOnly: true)[0]['matched_rule'])->toBe('list:01J');
})->with('query log stores');

it('exposes and filters log_only matches (flags bit 1), also on the Web rows and API v1', function (QueryLogRepository $repo) {
    $repo->ingest([
        contractRow(['qname' => 'watch.example.', 'source' => 'upstream', 'matched_rule' => 'list:01W', 'flags' => 2]),
        contractRow(['logged_at' => '2026-11-20T10:00:09Z', 'qname' => 'tunnel.example.', 'flags' => 1]),
    ]);

    expect(array_column($repo->search(QueryLogFilters::none())['rows'], 'log_only'))->toBe([true, false])
        ->and(array_column($repo->search(QueryLogFilters::fromArray(['log_only' => '1']))['rows'], 'qname'))->toBe(['watch.example.']);

    if ($repo instanceof TimescaleQueryLogRepository) {
        return;
    }
    $this->actingAs(userWithRole(Role::Viewer))->getJson('/logs/rows?log_only=1')->assertOk()
        ->assertJsonCount(1, 'rows')->assertJsonPath('rows.0.log_only', true);
    apiAs(userWithRole(Role::Viewer), ['logs:read'])->getJson('/api/v1/logs?log_only=true')->assertOk()
        ->assertJsonCount(1, 'data')->assertJsonPath('data.0.qname', 'watch.example.');
})->with('query log stores');
