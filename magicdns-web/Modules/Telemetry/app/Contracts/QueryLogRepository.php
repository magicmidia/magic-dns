<?php

declare(strict_types=1);

namespace Modules\Telemetry\Contracts;

use Carbon\CarbonInterface;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * Pluggable read side of the query logs (docs/11 §9). Default: PostgreSQL; ClickHouse/Timescale = new implementations.
 *
 * @phpstan-type QueryLogRow array{logged_at: string, node_id: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, flags: int}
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
     * @return list<array{t: int, total: int, cache: int, auth: int, upstream: int, blocked: int, errors: int, p99_us: int|null}>
     */
    public function timeSeries(CarbonInterface $from, CarbonInterface $to, int $bucketSeconds): array;

    /**
     * @return Totals
     */
    public function totals(CarbonInterface $since): array;

    /**
     * @return list<array{qname: string, count: int, matched_rule: string|null}>
     */
    public function topDomains(CarbonInterface $since, bool $blockedOnly = false, int $limit = 10): array;

    /**
     * @return list<array{client_ip: string, count: int, nxdomain: int}>
     */
    public function topClients(CarbonInterface $since, int $limit = 10): array;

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
}
