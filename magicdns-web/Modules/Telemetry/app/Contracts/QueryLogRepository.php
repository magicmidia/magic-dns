<?php

declare(strict_types=1);

namespace Modules\Telemetry\Contracts;

use Carbon\CarbonInterface;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * Pluggable query log store (docs/11 §9, docs/16 C9/C10): the Control Plane database (SqlQueryLogRepository) or
 * TimescaleDB (`telemetry.query_log.store`). `answers` = up to 8 answer RDATAs as text; `ede_code` = RFC 8914 code sent. `log_only` (read rows) = `flags` bit 1: a `log_only` blocklist matched.
 *
 * @phpstan-type HourlyStats array{node_id: string, total: int, blocked: int, cache: int, upstream: int, auth: int, rewrite: int, errors: int, refused: int, bogus: int, by_rcode: array<string, int>, by_protocol: array<string, int>, by_qtype: array<string, int>, latency_p50: int|null, latency_p95: int|null, latency_p99: int|null, top_names: array<string, int>, top_clients: array<string, int>, top_blocked: array<string, int>}
 * @phpstan-type QueryLogRow array{logged_at: string, node_id: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, flags: int, log_only?: bool, answers: list<string>, ede_code: int|null}
 * @phpstan-type Totals array{total: int, ipv4: int, ipv6: int, cache: int, auth: int, upstream: int, blocked: int, rewrite: int, errors: int}
 */
interface QueryLogRepository
{
    /**
     * Newest first, cursor-paginated.
     *
     * @return array{rows: list<QueryLogRow>, next_cursor: string|null}
     */
    public function search(QueryLogFilters $filters, int $limit = 100, ?string $cursor = null): array;

    /**
     * Rows logged after $since (oldest first, at most $limit).
     *
     * @return list<QueryLogRow>
     */
    public function tail(QueryLogFilters $filters, CarbonInterface $since, int $limit = 200): array;

    /**
     * The newest $limit rows of a node up to $until (one gateway batch, Live Tail), oldest first.
     *
     * @return list<QueryLogRow>
     */
    public function latestOfNode(string $nodeId, CarbonInterface $until, int $limit): array;

    /**
     * Per-bucket counts in [$from, $to): aligned to multiples of $bucketSeconds since the Unix epoch.
     *
     * @param  list<string>|null  $nodeIds  only these nodes (cluster filter, docs/16 C14); null = all
     * @return list<array{t: int, total: int, cache: int, auth: int, upstream: int, blocked: int, errors: int, p99_us: int|null}>
     */
    public function timeSeries(CarbonInterface $from, CarbonInterface $to, int $bucketSeconds, ?array $nodeIds = null): array;

    /**
     * @param  list<string>|null  $nodeIds  only these nodes (cluster filter, docs/16 C14); null = all
     * @return Totals
     */
    public function totals(CarbonInterface $since, ?array $nodeIds = null): array;

    /**
     * @param  list<string>|null  $nodeIds  only these nodes (cluster filter, docs/16 C14); null = all
     * @return list<array{qname: string, count: int, matched_rule: string|null}>
     */
    public function topDomains(CarbonInterface $since, bool $blockedOnly = false, int $limit = 10, ?array $nodeIds = null): array;

    /**
     * @param  list<string>|null  $nodeIds  only these nodes (cluster filter, docs/16 C14); null = all
     * @return list<array{client_ip: string, count: int, nxdomain: int}>
     */
    public function topClients(CarbonInterface $since, int $limit = 10, ?array $nodeIds = null): array;

    /**
     * Distinct client IPs since $since (internal DNS "clientes" KPI, docs/16 M-INT).
     */
    public function distinctClients(CarbonInterface $since): int;

    /**
     * Clients (non-null IP) reaching any of the minimums since $since, with the busiest node of each.
     *
     * @return list<array{client_ip: string, node_id: string, total: int, nxdomain: int, flagged: int}>
     */
    public function clientActivity(CarbonInterface $since, int $minTotal, int $minNxdomain, int $minFlagged): array;

    /**
     * Rows since $since grouped by source and rcode (Prometheus).
     *
     * @return list<array{source: string, rcode: string, count: int}>
     */
    public function countsBySourceAndRcode(CarbonInterface $since): array;

    /**
     * Per-node aggregate of [$from, $to) for `query_stats_hourly` (docs/16 C33): counters, distributions by rcode,
     * protocol and qtype, latency percentiles and the top 20 names, clients and blocked names.
     *
     * @return list<HourlyStats>
     */
    public function hourlyStats(CarbonInterface $from, CarbonInterface $to): array;

    /**
     * Writes rows collected by the Control Plane itself (external engines' query logs, docs/16 C15); the gateway
     * keeps writing magic-dnsd's rows with COPY. Returns how many were written.
     *
     * @param  list<QueryLogRow>  $rows
     */
    public function ingest(array $rows): int;
}
