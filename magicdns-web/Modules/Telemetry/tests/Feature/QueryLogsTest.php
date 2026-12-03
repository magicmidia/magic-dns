<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Core\Enums\Role;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Jobs\MaintainQueryLogPartitionsJob;
use Modules\Telemetry\Settings\TelemetrySettings;
use Modules\Telemetry\Support\QueryLogFilters;

// Partitions, any-prefix CIDR (inet) and p99 are PostgreSQL-only; QueryLogRepositoryContractTest covers every dialect.
uses()->group('pgsql');

/**
 * One query_logs row, written like the gateway does (plain INSERT into the partitioned parent).
 *
 * @param  array<string, mixed>  $row
 */
function insertQueryLog(array $row = []): void
{
    DB::table('query_logs')->insert([
        'node_id' => str_repeat('0', 26), 'client_ip' => '192.168.10.5',
        'qname' => 'example.com.', 'qtype' => 'A', 'rcode' => 'NOERROR', 'protocol' => 'udp', 'source' => 'cache',
        'latency_us' => 120, 'matched_rule' => null, 'flags' => 0, ...$row, 'logged_at' => queryLogTime($row['logged_at'] ?? now()),
    ]);
}

/**
 * @return list<string>
 */
function queryLogPartitions(): array
{
    return DB::table('pg_inherits')
        ->join('pg_class as c', 'c.oid', '=', 'pg_inherits.inhrelid')
        ->join('pg_class as p', 'p.oid', '=', 'pg_inherits.inhparent')
        ->where('p.relname', 'query_logs')->orderBy('c.relname')->pluck('c.relname')->map(strval(...))->all();
}

it('creates today + 2 day partitions, moves default rows into them and drops partitions past the retention', function () {
    $this->travelTo(CarbonImmutable::parse('2027-03-10 12:00', 'UTC'));
    // A row that arrived before its day partition existed, and one already past the retention.
    insertQueryLog(['logged_at' => '2027-03-11T08:00:00Z', 'qname' => 'early.example.']);
    insertQueryLog(['logged_at' => '2027-03-01T08:00:00Z', 'qname' => 'ancient.example.']);
    app(TelemetrySettings::class)->fill(['retention_days' => 7])->save();

    MaintainQueryLogPartitionsJob::dispatchSync();
    expect(queryLogPartitions())->toContain('query_logs_20270310', 'query_logs_20270311', 'query_logs_20270312')
        ->and(DB::table('query_logs_20270311')->pluck('qname')->all())->toBe(['early.example.'])
        ->and(DB::table('query_logs_default')->count())->toBe(0);

    // Eight days later: 2027-03-10 is now older than 7 days and goes; the job is idempotent.
    $this->travelTo(CarbonImmutable::parse('2027-03-18 00:10', 'UTC'));
    MaintainQueryLogPartitionsJob::dispatchSync();
    MaintainQueryLogPartitionsJob::dispatchSync();

    expect(queryLogPartitions())->not->toContain('query_logs_20270310')
        ->toContain('query_logs_20270311', 'query_logs_20270318', 'query_logs_20270320')
        ->and(DB::table('query_logs')->where('qname', 'early.example.')->count())->toBe(1);
});

it('filters by CIDR (IPv4/IPv6), exact or wildcard domain and paginates with a cursor across equal timestamps', function () {
    $repo = app(QueryLogRepository::class);
    $t = '2026-11-20T10:00:00.000001Z';
    insertQueryLog(['logged_at' => $t, 'client_ip' => '10.1.2.3', 'qname' => 'a.ads.example.']);
    insertQueryLog(['logged_at' => $t, 'client_ip' => '10.1.9.9', 'qname' => 'ads.example.', 'source' => 'blocked', 'matched_rule' => 'rule:ads.example']);
    insertQueryLog(['logged_at' => $t, 'client_ip' => '2001:db8:10::42', 'qname' => 'b.ads.example.']);
    insertQueryLog(['logged_at' => '2026-11-20T09:00:00Z', 'client_ip' => null, 'qname' => 'x_y.example.']);

    $search = fn (array $filters, int $limit = 100, ?string $cursor = null) => $repo->search(QueryLogFilters::fromArray($filters), $limit, $cursor);

    expect(array_column($search(['client' => '10.1.0.0/16'])['rows'], 'client_ip'))->toEqualCanonicalizing(['10.1.2.3', '10.1.9.9'])
        ->and(array_column($search(['client' => '2001:db8:10::/48'])['rows'], 'qname'))->toBe(['b.ads.example.'])
        ->and(array_column($search(['client' => '10.1.2.3'])['rows'], 'qname'))->toBe(['a.ads.example.'])
        // *.d = subdomains only, like filter rules.
        ->and(array_column($search(['domain' => '*.ads.example'])['rows'], 'qname'))->toEqualCanonicalizing(['a.ads.example.', 'b.ads.example.'])
        ->and(array_column($search(['domain' => 'ADS.example.'])['rows'], 'matched_rule'))->toBe(['rule:ads.example'])
        // `_` is literal, not a LIKE wildcard.
        ->and($search(['domain' => '*.example'])['rows'])->toHaveCount(4)
        ->and($search(['source' => 'blocked', 'rcode' => 'noerror'])['rows'])->toHaveCount(1)
        ->and($search(['from' => '2026-11-20T09:30:00Z'])['rows'])->toHaveCount(3);

    // Pages of 2 over three rows of the same microsecond + an older one: every row exactly once.
    $first = $search([], 2);
    $second = $search([], 2, $first['next_cursor']);
    expect($first['next_cursor'])->not->toBeNull()
        ->and($second['next_cursor'])->toBeNull()
        ->and(array_column([...$first['rows'], ...$second['rows']], 'qname'))
        ->toEqualCanonicalizing(['a.ads.example.', 'ads.example.', 'b.ads.example.', 'x_y.example.']);

    expect(fn () => QueryLogFilters::fromArray(['client' => '10.0.0.0/99', 'domain' => 'bad domain']))->toThrow(ValidationException::class)
        ->and(fn () => $search([], 10, 'garbage'))->toThrow(ValidationException::class);
});

it('aggregates totals, zero-filled time buckets and top lists', function () {
    $this->travelTo(CarbonImmutable::parse('2026-11-20 10:00:30', 'UTC'));
    $repo = app(QueryLogRepository::class);
    insertQueryLog(['logged_at' => '2026-11-20T10:00:10Z', 'latency_us' => 100]);
    insertQueryLog(['logged_at' => '2026-11-20T10:00:20Z', 'client_ip' => '2001:db8::1', 'source' => 'upstream', 'rcode' => 'NXDOMAIN', 'latency_us' => 9000]);
    insertQueryLog(['logged_at' => '2026-11-20T09:58:10Z', 'qname' => 'ads.example.', 'source' => 'blocked', 'matched_rule' => 'list:01J']);

    $series = $repo->timeSeries(now()->subMinutes(3), now(), 60);

    expect($repo->totals(now()->subMinute()))->toMatchArray(['total' => 2, 'ipv4' => 1, 'ipv6' => 1, 'cache' => 1, 'upstream' => 1, 'errors' => 1])
        // 09:57:30 → 10:00:30 in 60 s buckets aligned to the minute.
        ->and($series[0]['t'])->toBe(CarbonImmutable::parse('2026-11-20 09:57:00', 'UTC')->getTimestamp())
        ->and(array_column($series, 'total'))->toBe([0, 1, 0, 2])
        ->and($series[3]['p99_us'])->toBe(9000)
        ->and($repo->topDomains(now()->subHour(), blockedOnly: true))->toBe([['qname' => 'ads.example.', 'count' => 1, 'matched_rule' => 'list:01J']])
        ->and($repo->topClients(now()->subHour())[0])->toBe(['client_ip' => '192.168.10.5', 'count' => 2, 'nxdomain' => 0]);
});

it('exports the filtered query logs as CSV', function () {
    insertQueryLog(['qname' => 'a.example.', 'qtype' => 'A']);
    insertQueryLog(['qname' => 'mx.example.', 'qtype' => 'MX']);

    $csv = $this->actingAs(userWithRole(Role::Admin))->get('/logs/export?qtype=MX')->assertOk()->streamedContent();
    $lines = array_values(array_filter(explode("\n", $csv)));

    expect($lines)->toHaveCount(2)->and($lines[0])->toStartWith('logged_at,node,client_ip,qname')->and($lines[1])->toContain('mx.example.');
});
