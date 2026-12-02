<?php

declare(strict_types=1);

namespace Modules\Telemetry\Repositories;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * query_logs on PostgreSQL (partitioned by day, docs/11 §3).
 *
 * shortcut: Overview aggregates scan raw rows (fine for days of logs on one server); add rollup tables or a
 * columnar implementation (ClickHouse) of this contract when the 7-day window gets slow.
 */
final class PostgresQueryLogRepository implements QueryLogRepository
{
    private const string TIME = "to_char(logged_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')";

    /** Deterministic order among rows of the same microsecond (cursor offsets rely on it). */
    private const string ORDER = 'logged_at DESC, node_id, qname, qtype, client_ip, latency_us';

    public function search(QueryLogFilters $filters, int $limit = 100, ?string $cursor = null): array
    {
        $query = $this->filtered($filters);

        // Cursor = last timestamp seen + how many rows with exactly that timestamp were already returned.
        [$at, $skip] = $cursor === null ? [null, 0] : $this->decodeCursor($cursor);
        if ($at !== null) {
            $query->where('logged_at', '<=', $at);
        }

        $rows = $this->rows($query->orderByRaw(self::ORDER)->offset($skip)->limit($limit + 1));
        $more = count($rows) > $limit;
        $rows = array_slice($rows, 0, $limit);

        $next = null;
        if ($more && $rows !== []) {
            $last = $rows[array_key_last($rows)]['logged_at'];
            $same = count(array_filter($rows, fn (array $r): bool => $r['logged_at'] === $last));
            $next = $this->encodeCursor($last, $last === $at ? $skip + $same : $same);
        }

        return ['rows' => $rows, 'next_cursor' => $next];
    }

    public function tail(QueryLogFilters $filters, CarbonInterface $since, int $limit = 200): array
    {
        return array_reverse($this->rows($this->filtered($filters)->where('logged_at', '>', self::ts($since))
            ->orderByRaw(self::ORDER)->limit($limit)));
    }

    public function latestOfNode(string $nodeId, CarbonInterface $until, int $limit): array
    {
        return array_reverse($this->rows(DB::table('query_logs')->where('node_id', $nodeId)
            ->where('logged_at', '<=', self::ts($until))
            ->orderByRaw(self::ORDER)->limit($limit)));
    }

    public function timeSeries(CarbonInterface $from, CarbonInterface $to, int $bucketSeconds): array
    {
        $rows = DB::select(<<<'SQL'
            SELECT extract(epoch FROM date_bin(make_interval(secs => ?), logged_at, timestamptz '1970-01-01 00:00:00+00'))::bigint AS t,
                   count(*) AS total,
                   count(*) FILTER (WHERE source = 'cache') AS cache,
                   count(*) FILTER (WHERE source = 'auth') AS auth,
                   count(*) FILTER (WHERE source = 'upstream') AS upstream,
                   count(*) FILTER (WHERE source = 'blocked') AS blocked,
                   count(*) FILTER (WHERE rcode IN ('SERVFAIL', 'NXDOMAIN')) AS errors,
                   percentile_disc(0.99) WITHIN GROUP (ORDER BY latency_us) AS p99_us
            FROM query_logs
            WHERE logged_at >= ? AND logged_at < ?
            GROUP BY 1
        SQL, [$bucketSeconds, self::ts($from), self::ts($to)]);

        $byBucket = [];
        foreach ($rows as $row) {
            $byBucket[(int) $row->t] = $row;
        }

        // Every bucket of the window, zero-filled, so the chart's time axis has no holes.
        $series = [];
        for ($t = intdiv($from->getTimestamp(), $bucketSeconds) * $bucketSeconds; $t < $to->getTimestamp(); $t += $bucketSeconds) {
            $row = $byBucket[$t] ?? null;
            $series[] = [
                't' => $t,
                'total' => (int) ($row->total ?? 0),
                'cache' => (int) ($row->cache ?? 0),
                'auth' => (int) ($row->auth ?? 0),
                'upstream' => (int) ($row->upstream ?? 0),
                'blocked' => (int) ($row->blocked ?? 0),
                'errors' => (int) ($row->errors ?? 0),
                'p99_us' => isset($row->p99_us) ? (int) $row->p99_us : null,
            ];
        }

        return $series;
    }

    public function totals(CarbonInterface $since): array
    {
        $row = DB::selectOne(<<<'SQL'
            SELECT count(*) AS total,
                   count(*) FILTER (WHERE family(client_ip) = 4) AS ipv4,
                   count(*) FILTER (WHERE family(client_ip) = 6) AS ipv6,
                   count(*) FILTER (WHERE source = 'cache') AS cache,
                   count(*) FILTER (WHERE source = 'auth') AS auth,
                   count(*) FILTER (WHERE source = 'upstream') AS upstream,
                   count(*) FILTER (WHERE source = 'blocked') AS blocked,
                   count(*) FILTER (WHERE source = 'rewrite') AS rewrite,
                   count(*) FILTER (WHERE rcode IN ('SERVFAIL', 'NXDOMAIN')) AS errors
            FROM query_logs WHERE logged_at >= ?
        SQL, [self::ts($since)]);

        $keys = ['total', 'ipv4', 'ipv6', 'cache', 'auth', 'upstream', 'blocked', 'rewrite', 'errors'];

        return array_combine($keys, array_map(fn (string $k): int => (int) $row->{$k}, $keys));
    }

    public function topDomains(CarbonInterface $since, bool $blockedOnly = false, int $limit = 10): array
    {
        return DB::table('query_logs')
            ->where('logged_at', '>=', self::ts($since))
            ->when($blockedOnly, fn (Builder $q) => $q->where('source', 'blocked'))
            ->groupBy('qname')
            ->orderByDesc('count')->orderBy('qname')
            ->limit($limit)
            ->get([
                'qname',
                DB::raw('count(*) AS count'),
                DB::raw($blockedOnly ? 'mode() WITHIN GROUP (ORDER BY matched_rule) AS matched_rule' : 'NULL AS matched_rule'),
            ])
            ->map(fn (object $r): array => ['qname' => (string) $r->qname, 'count' => (int) $r->count, 'matched_rule' => $r->matched_rule])
            ->values()->all();
    }

    public function topClients(CarbonInterface $since, int $limit = 10): array
    {
        return DB::table('query_logs')
            ->where('logged_at', '>=', self::ts($since))
            ->whereNotNull('client_ip')
            ->groupBy('client_ip')
            ->orderByDesc('count')->orderBy('client_ip')
            ->limit($limit)
            ->get([DB::raw('host(client_ip) AS client_ip'), DB::raw('count(*) AS count'), DB::raw("count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain")])
            ->map(fn (object $r): array => ['client_ip' => (string) $r->client_ip, 'count' => (int) $r->count, 'nxdomain' => (int) $r->nxdomain])
            ->values()->all();
    }

    public function clientActivity(CarbonInterface $since, int $minTotal, int $minNxdomain, int $minFlagged): array
    {
        $rows = DB::select(<<<'SQL'
            SELECT host(client_ip) AS client_ip, mode() WITHIN GROUP (ORDER BY node_id) AS node_id, count(*) AS total,
                   count(*) FILTER (WHERE rcode = 'NXDOMAIN') AS nxdomain, count(*) FILTER (WHERE flags & 1 = 1) AS flagged
            FROM query_logs
            WHERE logged_at >= ? AND client_ip IS NOT NULL
            GROUP BY client_ip
            HAVING count(*) >= ? OR count(*) FILTER (WHERE rcode = 'NXDOMAIN') >= ? OR count(*) FILTER (WHERE flags & 1 = 1) >= ?
            ORDER BY client_ip
        SQL, [self::ts($since), $minTotal, $minNxdomain, $minFlagged]);

        return array_map(fn (object $r): array => [
            'client_ip' => (string) $r->client_ip, 'node_id' => (string) $r->node_id,
            'total' => (int) $r->total, 'nxdomain' => (int) $r->nxdomain, 'flagged' => (int) $r->flagged,
        ], $rows);
    }

    public function countsBySourceAndRcode(CarbonInterface $since): array
    {
        return DB::table('query_logs')
            ->where('logged_at', '>=', self::ts($since))
            ->groupBy('source', 'rcode')->orderBy('source')->orderBy('rcode')
            ->get(['source', 'rcode', DB::raw('count(*) AS count')])
            ->map(fn (object $r): array => ['source' => (string) $r->source, 'rcode' => (string) $r->rcode, 'count' => (int) $r->count])
            ->values()->all();
    }

    private function filtered(QueryLogFilters $f): Builder
    {
        return DB::table('query_logs')
            ->when($f->domain !== null && str_starts_with($f->domain, '*.'),
                fn (Builder $q) => $q->where('qname', 'like', '%'.addcslashes(substr((string) $f->domain, 1), '\\%_')))
            ->when($f->domain !== null && ! str_starts_with($f->domain, '*.'), fn (Builder $q) => $q->where('qname', $f->domain))
            ->when($f->client !== null, fn (Builder $q) => $q->whereRaw('client_ip <<= ?::inet', [$f->client]))
            ->when($f->nodeId !== null, fn (Builder $q) => $q->where('node_id', $f->nodeId))
            ->when($f->qtype !== null, fn (Builder $q) => $q->where('qtype', $f->qtype))
            ->when($f->rcode !== null, fn (Builder $q) => $q->where('rcode', $f->rcode))
            ->when($f->source !== null, fn (Builder $q) => $q->where('source', $f->source))
            ->when($f->protocol !== null, fn (Builder $q) => $q->where('protocol', $f->protocol))
            ->when($f->from !== null, fn (Builder $q) => $q->where('logged_at', '>=', self::ts($f->from)))
            ->when($f->to !== null, fn (Builder $q) => $q->where('logged_at', '<', self::ts($f->to)));
    }

    /**
     * @return list<array{logged_at: string, node_id: string, client_ip: string|null, qname: string, qtype: string, rcode: string, protocol: string, source: string, latency_us: int, matched_rule: string|null, flags: int}>
     */
    private function rows(Builder $query): array
    {
        return $query->get([
            DB::raw(self::TIME.' AS logged_at'), 'node_id', DB::raw('host(client_ip) AS client_ip'), 'qname', 'qtype', 'rcode',
            'protocol', 'source', 'latency_us', 'matched_rule', 'flags',
        ])->map(fn (object $r): array => [
            'logged_at' => (string) $r->logged_at,
            'node_id' => trim((string) $r->node_id),
            'client_ip' => $r->client_ip,
            'qname' => (string) $r->qname,
            'qtype' => (string) $r->qtype,
            'rcode' => (string) $r->rcode,
            'protocol' => (string) $r->protocol,
            'source' => (string) $r->source,
            'latency_us' => (int) $r->latency_us,
            'matched_rule' => $r->matched_rule,
            'flags' => (int) $r->flags,
        ])->values()->all();
    }

    private function encodeCursor(string $at, int $skip): string
    {
        return rtrim(strtr(base64_encode($at.'|'.$skip), '+/', '-_'), '=');
    }

    /**
     * @return array{0: string, 1: int}
     *
     * @throws ValidationException
     */
    private function decodeCursor(string $cursor): array
    {
        $parts = explode('|', (string) base64_decode(strtr($cursor, '-_', '+/'), true));
        // The tie offset only grows within one microsecond; a huge one is a crafted cursor forcing a costly OFFSET.
        if (count($parts) !== 2 || ! ctype_digit($parts[1]) || strlen($parts[1]) > 5 || (int) $parts[1] > 10_000 || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/', $parts[0]) !== 1) {
            throw ValidationException::withMessages(['cursor' => __('Invalid cursor.')]);
        }

        return [$parts[0], (int) $parts[1]];
    }

    /**
     * ISO-8601 UTC with microseconds, the format of every `logged_at` this repository returns.
     */
    private static function ts(?CarbonInterface $time): string
    {
        return CarbonImmutable::instance($time ?? now())->utc()->format('Y-m-d\TH:i:s.u\Z');
    }
}
