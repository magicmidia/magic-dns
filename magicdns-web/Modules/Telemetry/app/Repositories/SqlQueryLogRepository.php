<?php

declare(strict_types=1);

namespace Modules\Telemetry\Repositories;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Support\QueryLogFilters;

/**
 * query_logs in the Control Plane database (docs/11 §3, docs/16 §8.2): PostgreSQL (partitioned by day, `inet`,
 * `text[]`) or MySQL/SQLite (plain table pruned by date, IP and answers as text/JSON). TimescaleQueryLogRepository
 * reuses it on its own connection.
 *
 * shortcut: Overview aggregates scan raw rows (fine for days of logs on one server); add rollup tables or a
 * columnar implementation (ClickHouse) of this contract when the 7-day window gets slow.
 *
 * @phpstan-import-type QueryLogRow from QueryLogRepository
 */
class SqlQueryLogRepository implements QueryLogRepository
{
    /** Deterministic order among rows of the same microsecond (cursor offsets rely on it). */
    private const string ORDER = 'logged_at DESC, node_id, qname, qtype, client_ip, latency_us';

    private const int INGEST_CHUNK = 500;

    public function __construct(protected ?string $connection = null) {}

    public function search(QueryLogFilters $filters, int $limit = 100, ?string $cursor = null): array
    {
        $query = $this->filtered($filters);

        // Cursor = last timestamp seen + how many rows with exactly that timestamp were already returned.
        [$at, $skip] = $cursor === null ? [null, 0] : $this->decodeCursor($cursor);
        if ($at !== null) {
            $query->where('logged_at', '<=', $this->ts(CarbonImmutable::parse($at)));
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
        return array_reverse($this->rows($this->filtered($filters)->where('logged_at', '>', $this->ts($since))
            ->orderByRaw(self::ORDER)->limit($limit)));
    }

    public function latestOfNode(string $nodeId, CarbonInterface $until, int $limit): array
    {
        return array_reverse($this->rows($this->db()->table('query_logs')->where('node_id', $nodeId)
            ->where('logged_at', '<=', $this->ts($until))
            ->orderByRaw(self::ORDER)->limit($limit)));
    }

    public function timeSeries(CarbonInterface $from, CarbonInterface $to, int $bucketSeconds, ?array $nodeIds = null): array
    {
        $pgsql = $this->driver() === 'pgsql';
        $bucket = $pgsql ? 'extract(epoch FROM '.$this->bucket().')::bigint' : $this->epoch().' - ('.$this->epoch().' % ?)';
        // shortcut: p99 only on PostgreSQL (percentile_disc); MySQL/SQLite show the series without it.
        $p99 = $pgsql ? 'percentile_disc(0.99) WITHIN GROUP (ORDER BY latency_us)' : 'NULL';
        [$nodeSql, $nodeBindings] = $this->nodeClause($nodeIds);

        $rows = $this->db()->select(<<<SQL
            SELECT {$bucket} AS t,
                   count(*) AS total,
                   {$this->count("source = 'cache'")} AS cache,
                   {$this->count("source = 'auth'")} AS auth,
                   {$this->count("source = 'upstream'")} AS upstream,
                   {$this->count("source = 'blocked'")} AS blocked,
                   {$this->count("rcode IN ('SERVFAIL', 'NXDOMAIN')")} AS errors,
                   {$p99} AS p99_us
            FROM query_logs
            WHERE logged_at >= ? AND logged_at < ?{$nodeSql}
            GROUP BY 1
        SQL, [$bucketSeconds, $this->ts($from), $this->ts($to), ...$nodeBindings]);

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

    public function totals(CarbonInterface $since, ?array $nodeIds = null): array
    {
        $ip = $this->ip();
        [$nodeSql, $nodeBindings] = $this->nodeClause($nodeIds);
        $row = $this->db()->selectOne(<<<SQL
            SELECT count(*) AS total,
                   {$this->count("client_ip IS NOT NULL AND {$ip} NOT LIKE '%:%'")} AS ipv4,
                   {$this->count("{$ip} LIKE '%:%'")} AS ipv6,
                   {$this->count("source = 'cache'")} AS cache,
                   {$this->count("source = 'auth'")} AS auth,
                   {$this->count("source = 'upstream'")} AS upstream,
                   {$this->count("source = 'blocked'")} AS blocked,
                   {$this->count("source = 'rewrite'")} AS rewrite,
                   {$this->count("rcode IN ('SERVFAIL', 'NXDOMAIN')")} AS errors
            FROM query_logs WHERE logged_at >= ?{$nodeSql}
        SQL, [$this->ts($since), ...$nodeBindings]);

        $keys = ['total', 'ipv4', 'ipv6', 'cache', 'auth', 'upstream', 'blocked', 'rewrite', 'errors'];

        return array_combine($keys, array_map(fn (string $k): int => (int) $row->{$k}, $keys));
    }

    public function topDomains(CarbonInterface $since, bool $blockedOnly = false, int $limit = 10, ?array $nodeIds = null): array
    {
        return $this->db()->table('query_logs')
            ->where('logged_at', '>=', $this->ts($since))
            ->when($nodeIds !== null, fn (Builder $q) => $q->whereIn('node_id', (array) $nodeIds))
            ->when($blockedOnly, fn (Builder $q) => $q->where('source', 'blocked'))
            ->groupBy('qname')
            ->orderByDesc('count')->orderBy('qname')
            ->limit($limit)
            ->get([
                'qname',
                DB::raw('count(*) AS count'),
                DB::raw($blockedOnly ? $this->mode('matched_rule').' AS matched_rule' : 'NULL AS matched_rule'),
            ])
            ->map(fn (object $r): array => ['qname' => (string) $r->qname, 'count' => (int) $r->count, 'matched_rule' => $r->matched_rule])
            ->values()->all();
    }

    public function topClients(CarbonInterface $since, int $limit = 10, ?array $nodeIds = null): array
    {
        return $this->db()->table('query_logs')
            ->where('logged_at', '>=', $this->ts($since))
            ->when($nodeIds !== null, fn (Builder $q) => $q->whereIn('node_id', (array) $nodeIds))
            ->whereNotNull('client_ip')
            ->groupBy('client_ip')
            ->orderByDesc('count')->orderBy('client_ip')
            ->limit($limit)
            ->get([DB::raw($this->ip().' AS client_ip'), DB::raw('count(*) AS count'), DB::raw($this->count("rcode = 'NXDOMAIN'").' AS nxdomain')])
            ->map(fn (object $r): array => ['client_ip' => (string) $r->client_ip, 'count' => (int) $r->count, 'nxdomain' => (int) $r->nxdomain])
            ->values()->all();
    }

    public function distinctClients(CarbonInterface $since): int
    {
        return $this->db()->table('query_logs')->where('logged_at', '>=', $this->ts($since))->whereNotNull('client_ip')
            ->distinct()->count('client_ip');
    }

    public function clientActivity(CarbonInterface $since, int $minTotal, int $minNxdomain, int $minFlagged): array
    {
        $nxdomain = $this->count("rcode = 'NXDOMAIN'");
        $flagged = $this->count('(flags & 1) = 1');
        $rows = $this->db()->select(<<<SQL
            SELECT {$this->ip()} AS client_ip, {$this->mode('node_id')} AS node_id, count(*) AS total,
                   {$nxdomain} AS nxdomain, {$flagged} AS flagged
            FROM query_logs
            WHERE logged_at >= ? AND client_ip IS NOT NULL
            GROUP BY client_ip
            HAVING count(*) >= ? OR {$nxdomain} >= ? OR {$flagged} >= ?
            ORDER BY client_ip
        SQL, [$this->ts($since), $minTotal, $minNxdomain, $minFlagged]);

        return array_map(fn (object $r): array => [
            'client_ip' => (string) $r->client_ip, 'node_id' => trim((string) $r->node_id),
            'total' => (int) $r->total, 'nxdomain' => (int) $r->nxdomain, 'flagged' => (int) $r->flagged,
        ], $rows);
    }

    public function hourlyStats(CarbonInterface $from, CarbonInterface $to): array
    {
        $window = fn () => $this->db()->table('query_logs')->where('logged_at', '>=', $this->ts($from))->where('logged_at', '<', $this->ts($to));
        $pgsql = $this->driver() === 'pgsql';
        $percentiles = $pgsql ? ', percentile_disc(0.5) WITHIN GROUP (ORDER BY latency_us) AS p50, percentile_disc(0.95) WITHIN GROUP (ORDER BY latency_us) AS p95, percentile_disc(0.99) WITHIN GROUP (ORDER BY latency_us) AS p99' : '';
        $totals = $window()->groupBy('node_id')->selectRaw(<<<SQL
            node_id, count(*) AS total,
            {$this->count("source = 'blocked'")} AS blocked, {$this->count("source = 'cache'")} AS cache,
            {$this->count("source = 'upstream'")} AS upstream, {$this->count("source = 'auth'")} AS auth,
            {$this->count("source = 'rewrite'")} AS rewrite, {$this->count("rcode IN ('SERVFAIL', 'NXDOMAIN')")} AS errors,
            {$this->count("rcode = 'REFUSED'")} AS refused, {$this->count('ede_code = 6')} AS bogus{$percentiles}
        SQL)->get();

        // node => value => count, for one column (top N when $limit is set).
        $grouped = function (string $column, ?int $limit = null, bool $blocked = false) use ($window): array {
            $out = [];
            foreach ($window()->when($blocked, fn (Builder $q) => $q->where('source', 'blocked'))->whereNotNull($column)
                ->groupBy('node_id', $column)->get(['node_id', DB::raw(($column === 'client_ip' ? $this->ip() : $column).' AS v'), DB::raw('count(*) AS c')]) as $r) {
                $out[trim((string) $r->node_id)][(string) $r->v] = (int) $r->c;
            }
            foreach ($out as &$values) {
                arsort($values);
                $values = $limit === null ? $values : array_slice($values, 0, $limit, true);
            }

            return $out;
        };
        [$rcodes, $protocols, $qtypes] = [$grouped('rcode'), $grouped('protocol'), $grouped('qtype')];
        [$names, $clients, $blockedNames] = [$grouped('qname', 20), $grouped('client_ip', 20), $grouped('qname', 20, true)];

        return $totals->map(function (object $r) use ($pgsql, $window, $rcodes, $protocols, $qtypes, $names, $clients, $blockedNames): array {
            $node = trim((string) $r->node_id);
            // shortcut: outside PostgreSQL the percentiles come from ORDER BY … OFFSET (one sort per node-hour).
            $percentile = fn (float $p): ?int => $pgsql
                ? (isset($r->{'p'.(int) ($p * 100)}) ? (int) $r->{'p'.(int) ($p * 100)} : null)
                : (int) $window()->where('node_id', $node)->orderBy('latency_us')->offset(max(0, (int) ceil($p * (int) $r->total) - 1))->value('latency_us');

            return [
                'node_id' => $node,
                ...array_map(intval(...), ['total' => $r->total, 'blocked' => $r->blocked, 'cache' => $r->cache, 'upstream' => $r->upstream,
                    'auth' => $r->auth, 'rewrite' => $r->rewrite, 'errors' => $r->errors, 'refused' => $r->refused, 'bogus' => $r->bogus]),
                'by_rcode' => $rcodes[$node] ?? [], 'by_protocol' => $protocols[$node] ?? [], 'by_qtype' => $qtypes[$node] ?? [],
                'latency_p50' => $percentile(0.5), 'latency_p95' => $percentile(0.95), 'latency_p99' => $percentile(0.99),
                'top_names' => $names[$node] ?? [], 'top_clients' => $clients[$node] ?? [], 'top_blocked' => $blockedNames[$node] ?? [],
            ];
        })->values()->all();
    }

    public function countsBySourceAndRcode(CarbonInterface $since): array
    {
        return $this->db()->table('query_logs')
            ->where('logged_at', '>=', $this->ts($since))
            ->groupBy('source', 'rcode')->orderBy('source')->orderBy('rcode')
            ->get(['source', 'rcode', DB::raw('count(*) AS count')])
            ->map(fn (object $r): array => ['source' => (string) $r->source, 'rcode' => (string) $r->rcode, 'count' => (int) $r->count])
            ->values()->all();
    }

    public function ingest(array $rows): int
    {
        $pgsql = $this->driver() === 'pgsql';
        $records = array_map(fn (array $r): array => [
            'logged_at' => $this->ts(CarbonImmutable::parse($r['logged_at'])),
            'node_id' => $r['node_id'],
            'client_ip' => $r['client_ip'],
            'qname' => $r['qname'],
            'qtype' => $r['qtype'],
            'rcode' => $r['rcode'],
            'protocol' => $r['protocol'],
            'source' => $r['source'],
            'latency_us' => $r['latency_us'],
            'matched_rule' => $r['matched_rule'],
            'flags' => $r['flags'],
            'answers' => $r['answers'] === [] ? null : ($pgsql ? self::pgArray($r['answers']) : json_encode($r['answers'], JSON_THROW_ON_ERROR)),
            'ede_code' => $r['ede_code'],
        ], $rows);

        foreach (array_chunk($records, self::INGEST_CHUNK) as $chunk) {
            $this->db()->table('query_logs')->insert($chunk);
        }

        return count($records);
    }

    /**
     * Time bucket of `logged_at` (PostgreSQL), aligned to the Unix epoch; the bucket width is the first binding.
     */
    protected function bucket(): string
    {
        return "date_bin(make_interval(secs => ?), logged_at, timestamptz '1970-01-01 00:00:00+00')";
    }

    protected function db(): Connection
    {
        return DB::connection($this->connection);
    }

    /**
     * `AND node_id IN (…)` for the raw aggregate queries; an empty list matches nothing.
     *
     * @param  list<string>|null  $nodeIds
     * @return array{0: string, 1: list<string>}
     */
    private function nodeClause(?array $nodeIds): array
    {
        return match (true) {
            $nodeIds === null => ['', []],
            $nodeIds === [] => [' AND 1 = 0', []],
            default => [' AND node_id IN ('.implode(', ', array_fill(0, count($nodeIds), '?')).')', $nodeIds],
        };
    }

    private function driver(): string
    {
        return $this->db()->getDriverName();
    }

    private function filtered(QueryLogFilters $f): Builder
    {
        return $this->db()->table('query_logs')
            ->when($f->domain !== null && str_starts_with($f->domain, '*.'),
                fn (Builder $q) => $q->where('qname', 'like', '%'.addcslashes(substr((string) $f->domain, 1), '\\%_')))
            ->when($f->domain !== null && ! str_starts_with($f->domain, '*.'), fn (Builder $q) => $q->where('qname', $f->domain))
            ->when($f->client !== null, fn (Builder $q) => $this->whereClient($q, (string) $f->client))
            ->when($f->nodeId !== null, fn (Builder $q) => $q->where('node_id', $f->nodeId))
            ->when($f->nodeIds !== null, fn (Builder $q) => $q->whereIn('node_id', (array) $f->nodeIds))
            ->when($f->qtype !== null, fn (Builder $q) => $q->where('qtype', $f->qtype))
            ->when($f->rcode !== null, fn (Builder $q) => $q->where('rcode', $f->rcode))
            ->when($f->source !== null, fn (Builder $q) => $q->where('source', $f->source))
            ->when($f->protocol !== null, fn (Builder $q) => $q->where('protocol', $f->protocol))
            ->when($f->logOnly, fn (Builder $q) => $q->whereRaw('(flags & 2) = 2'))
            ->when($f->from !== null, fn (Builder $q) => $q->where('logged_at', '>=', $this->ts($f->from)))
            ->when($f->to !== null, fn (Builder $q) => $q->where('logged_at', '<', $this->ts($f->to)));
    }

    /**
     * $cidr is normalized (QueryLogFilters). PostgreSQL: any prefix (`inet <<=`). MySQL/SQLite store the IP as text.
     *
     * shortcut: on MySQL/SQLite only exact addresses and IPv4 /8, /16, /24 prefixes (text prefix match); move to
     * PostgreSQL for arbitrary CIDR searches.
     *
     * @throws ValidationException
     */
    private function whereClient(Builder $query, string $cidr): Builder
    {
        if ($this->driver() === 'pgsql') {
            return $query->whereRaw('client_ip <<= ?::inet', [$cidr]);
        }

        [$address, $bits] = explode('/', $cidr, 2);
        if ($bits === '32' || $bits === '128') {
            return $query->where('client_ip', $address);
        }
        if (in_array($bits, ['8', '16', '24'], true) && ! str_contains($address, ':')) {
            $octets = array_slice(explode('.', $address), 0, intdiv((int) $bits, 8));

            return $query->where('client_ip', 'like', implode('.', $octets).'.%');
        }

        throw ValidationException::withMessages(['client' => __('On this database, search an exact address or an IPv4 /8, /16 or /24 prefix.')]);
    }

    /**
     * @return list<QueryLogRow>
     */
    private function rows(Builder $query): array
    {
        $answers = $this->driver() === 'pgsql' ? 'array_to_json(answers)' : 'answers';

        return $query->get([
            'logged_at', 'node_id', DB::raw($this->ip().' AS client_ip'), 'qname', 'qtype', 'rcode',
            'protocol', 'source', 'latency_us', 'matched_rule', 'flags', DB::raw($answers.' AS answers'), 'ede_code',
        ])->map(fn (object $r): array => [
            'logged_at' => self::iso((string) $r->logged_at),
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
            'log_only' => ((int) $r->flags & 2) === 2,
            'answers' => array_values(array_map('strval', is_string($r->answers) ? (array) json_decode($r->answers, true) : [])),
            'ede_code' => $r->ede_code === null ? null : (int) $r->ede_code,
        ])->values()->all();
    }

    /**
     * Client IP as text (PostgreSQL `inet` → address without the /32 or /128).
     */
    private function ip(): string
    {
        return $this->driver() === 'pgsql' ? 'host(client_ip)' : 'client_ip';
    }

    private function count(string $condition): string
    {
        return "sum(CASE WHEN {$condition} THEN 1 ELSE 0 END)";
    }

    /**
     * Most frequent value (PostgreSQL); elsewhere the greatest one stands in.
     */
    private function mode(string $column): string
    {
        return $this->driver() === 'pgsql' ? "mode() WITHIN GROUP (ORDER BY {$column})" : "max({$column})";
    }

    private function epoch(): string
    {
        // unix_timestamp() would read the UTC DATETIME in the session time zone.
        return $this->driver() === 'mysql' ? "timestampdiff(SECOND, '1970-01-01 00:00:00', logged_at)" : "CAST(strftime('%s', logged_at) AS INTEGER)";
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
     * Bound value for `logged_at`: ISO-8601 UTC with microseconds on PostgreSQL, `Y-m-d H:i:s.u` (UTC) on MySQL/SQLite,
     * whose columns compare as text/datetime without a time zone.
     */
    private function ts(?CarbonInterface $time): string
    {
        $time = CarbonImmutable::instance($time ?? now())->utc();

        return $this->driver() === 'pgsql' ? $time->format('Y-m-d\TH:i:s.u\Z') : $time->format('Y-m-d H:i:s.u');
    }

    /**
     * Stored `logged_at` (any driver's text form; no zone = UTC) → the ISO-8601 form every row and cursor uses.
     */
    private static function iso(string $stored): string
    {
        return CarbonImmutable::parse($stored, 'UTC')->utc()->format('Y-m-d\TH:i:s.u\Z');
    }

    /**
     * PostgreSQL array literal of text values.
     *
     * @param  list<string>  $values
     */
    private static function pgArray(array $values): string
    {
        return '{'.implode(',', array_map(fn (string $v): string => '"'.addcslashes($v, '"\\').'"', $values)).'}';
    }
}
