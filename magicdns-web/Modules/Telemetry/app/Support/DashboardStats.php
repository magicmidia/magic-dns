<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Carbon\CarbonImmutable;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Modules\Telemetry\Models\Incident;

/**
 * Blocks of the Dashboard (M-DASH, docs/16 C33) for 24 h / 7 d / 30 d. Query volume comes from
 * `query_stats_hourly` only (never `query_logs`); the rest reads the current state.
 *
 * shortcut: reads other modules' tables directly (zones, records, nodes, keys, certificates, tokens, audit), like
 * the Overview already does; move to read contracts when those modules expose them.
 */
final readonly class DashboardStats
{
    /** period => [seconds, series bucket seconds] */
    public const array PERIODS = ['24h' => [86400, 3600], '7d' => [604800, 21600], '30d' => [2592000, 86400]];

    private CarbonImmutable $now;

    private CarbonImmutable $from;

    private int $bucket;

    /**
     * @param  list<string>|null  $nodeIds  cluster filter (null = all nodes)
     */
    public function __construct(private string $period, private ?array $nodeIds = null, ?CarbonImmutable $now = null)
    {
        [$seconds, $this->bucket] = self::PERIODS[$period];
        $this->now = ($now ?? CarbonImmutable::now('UTC'))->utc();
        $this->from = $this->now->subSeconds($seconds);
    }

    /**
     * @return array<string, mixed>
     */
    public function all(): array
    {
        return [
            'period' => $this->period,
            'periods' => array_keys(self::PERIODS),
            'status' => $this->status(),
            'facts' => $this->facts(),
            'kpis' => $this->kpis(),
            'volume' => $this->volume(),
            'topology' => $this->topology(),
            'servers' => $this->servers(),
            'zones' => $this->zoneStates(),
            'expirations' => $this->expirations(),
            'distributions' => $this->distributions(),
            'security' => $this->security(),
            'attention' => $this->attention(),
            'changes' => $this->changes(),
            'top' => $this->top(),
        ];
    }

    /**
     * @return array{state: 'normal'|'degraded', reasons: list<string>}
     */
    public function status(): array
    {
        $down = $this->nodes()->whereIn('status', ['offline', 'degraded'])->count();
        $crit = Incident::query()->whereIn('status', ['open', 'acknowledged'])->where('severity', 'crit')
            ->when($this->nodeIds !== null, fn ($q) => $q->where(fn ($w) => $w->whereNull('node_id')->orWhereIn('node_id', (array) $this->nodeIds)))->count();
        $reasons = array_values(array_filter([
            $down > 0 ? 'nodes_down' : null,
            $crit > 0 ? 'critical_incidents' : null,
        ]));

        return ['state' => $reasons === [] ? 'normal' : 'degraded', 'reasons' => $reasons, 'nodes_down' => $down, 'critical_incidents' => $crit];
    }

    /**
     * @return array{zones: int, records: int, servers: int, version: string}
     */
    public function facts(): array
    {
        return [
            'zones' => DB::table('zones')->where('type', '<>', 'catalog')->count(),
            'records' => DB::table('records')->count(),
            'servers' => $this->nodes()->count(),
            'version' => (string) config('app.version'),
        ];
    }

    /**
     * Totals of the period with the % change against the previous period of the same length, and a series per KPI.
     *
     * @return array<string, array{value: float|int|null, delta: float|null, series: list<float|int|null>}>
     */
    public function kpis(): array
    {
        $current = $this->totals($this->from, $this->now);
        $previous = $this->totals($this->from->subSeconds($this->now->getTimestamp() - $this->from->getTimestamp()), $this->from);
        $series = $this->series();
        $kpi = fn (string $key, callable $value): array => [
            'value' => $value($current),
            'delta' => OverviewKpis::change($value($current), $value($previous)),
            'series' => array_map(fn (array $point): float|int|null => $value($point), $series),
        ];
        $seconds = max(1, $this->now->getTimestamp() - $this->from->getTimestamp());

        return [
            'queries' => $kpi('queries', fn (array $t): int => $t['total']),
            'qps' => $kpi('qps', fn (array $t): float => round($t['total'] / ($t['seconds'] ?? $seconds), 2)),
            'blocked_percent' => $kpi('blocked_percent', fn (array $t): ?float => self::share($t['blocked'], $t['total'])),
            'cache_hit_percent' => $kpi('cache_hit_percent', fn (array $t): ?float => self::share($t['cache'], $t['cache'] + $t['upstream'])),
            'error_percent' => $kpi('error_percent', fn (array $t): ?float => self::share($t['errors'], $t['total'])),
            'latency_p95_us' => $kpi('latency_p95_us', fn (array $t): ?int => $t['latency_p95']),
        ];
    }

    /**
     * Answered × blocked per series bucket.
     *
     * @return list<array{t: int, answered: int, blocked: int}>
     */
    public function volume(): array
    {
        return array_map(fn (array $p): array => ['t' => $p['t'], 'answered' => $p['total'] - $p['blocked'], 'blocked' => $p['blocked']], $this->series());
    }

    /**
     * @return list<array{id: string, name: string, nodes: list<array{id: string, name: string, role: string|null, status: string}>}>
     */
    public function topology(): array
    {
        $nodes = $this->nodes()->orderBy('name')->get(['id', 'name', 'role', 'status', 'cluster_id']);
        $clusters = DB::table('clusters')->orderBy('name')->pluck('name', 'id');

        return $nodes->groupBy(fn (object $n): string => (string) ($n->cluster_id ?? ''))
            ->map(fn ($members, string $cluster): array => [
                'id' => $cluster === '' ? null : $cluster,
                'name' => $cluster === '' ? null : ($clusters[$cluster] ?? null),
                'nodes' => $members->map(fn (object $n): array => ['id' => (string) $n->id, 'name' => (string) $n->name, 'role' => $n->role, 'status' => (string) $n->status])->values()->all(),
            ])->values()->all();
    }

    /**
     * @return list<array{id: string, name: string, status: string, qps: float|null, latency_p99_us: int|null, lag_ms: int|null}>
     */
    public function servers(): array
    {
        $lag = DB::table('node_zone_sync')->groupBy('node_id')->selectRaw('node_id, max(lag_ms) AS max_lag')->pluck('max_lag', 'node_id');

        return $this->nodes()->orderBy('name')->get(['id', 'name', 'status', 'metrics'])->map(function (object $n) use ($lag): array {
            $metrics = is_string($n->metrics) ? (array) json_decode($n->metrics, true) : [];

            return [
                'id' => (string) $n->id,
                'name' => (string) $n->name,
                'status' => (string) $n->status,
                'qps' => isset($metrics['qps']) ? round((float) $metrics['qps'], 1) : null,
                'latency_p99_us' => isset($metrics['latency_p99_us']) ? (int) $metrics['latency_p99_us'] : null,
                'lag_ms' => isset($lag[$n->id]) ? (int) $lag[$n->id] : null,
            ];
        })->values()->all();
    }

    /**
     * Zones by their worst sync state across nodes: failed > pending (pending/syncing) > synced; none = no node.
     *
     * @return array{synced: int, pending: int, failed: int, unassigned: int}
     */
    public function zoneStates(): array
    {
        $worst = DB::table('node_zone_sync')
            ->when($this->nodeIds !== null, fn (Builder $q) => $q->whereIn('node_id', (array) $this->nodeIds))
            ->groupBy('zone_id')
            ->selectRaw("zone_id, max(CASE status WHEN 'failed' THEN 3 WHEN 'pending' THEN 2 WHEN 'syncing' THEN 2 ELSE 1 END) AS state_rank")
            ->pluck('state_rank', 'zone_id');
        $total = DB::table('zones')->where('type', '<>', 'catalog')->count();
        $counts = array_count_values(array_map(intval(...), $worst->all()));

        return [
            'synced' => $counts[1] ?? 0,
            'pending' => $counts[2] ?? 0,
            'failed' => $counts[3] ?? 0,
            'unassigned' => max(0, $total - $worst->count()),
        ];
    }

    /**
     * TSIG keys, DNSSEC keys, TLS certificates and API tokens due within 30 days (or overdue), soonest first.
     *
     * @return list<array{kind: string, name: string, due_at: string, days: int, link: string}>
     */
    public function expirations(): array
    {
        $horizon = $this->now->addDays(30);
        $items = [];
        $add = function (string $kind, string $name, CarbonImmutable $due, string $link) use (&$items, $horizon): void {
            if ($due->lte($horizon)) {
                $items[] = ['kind' => $kind, 'name' => $name, 'due_at' => $due->toIso8601ZuluString(), 'days' => (int) floor($this->now->diffInDays($due, false)), 'link' => $link];
            }
        };

        $tsigDays = (int) self::setting('security', 'tsig_rotation_days', 180);
        $tsigColumns = Schema::hasColumn('tsig_keys', 'rotated_at') ? ['id', 'name', 'created_at', 'rotated_at'] : ['id', 'name', 'created_at'];
        foreach (DB::table('tsig_keys')->get($tsigColumns) as $k) {
            $add('tsig', (string) $k->name, CarbonImmutable::parse((string) ($k->rotated_at ?? $k->created_at))->addDays($tsigDays), route('security.tsig-keys.index', absolute: false));
        }

        $lifetimes = ['zsk' => (int) self::setting('dnssec', 'zsk_rotation_days', 90), 'ksk' => (int) self::setting('dnssec', 'ksk_rotation_days', 365)];
        foreach (DB::table('dnssec_keys as k')->join('zones as z', 'z.id', '=', 'k.zone_id')->where('z.dnssec_enabled', true)
            ->where('k.state', 'active')->whereNull('k.inactive_at')->whereNotNull('k.activated_at')
            ->get(['k.role', 'k.key_tag', 'k.activated_at', 'z.name', 'z.id as zone_id']) as $k) {
            $role = strtolower((string) $k->role);
            $add($role === 'ksk' ? 'ksk' : 'zsk', sprintf('%s (%d)', $k->name, $k->key_tag),
                CarbonImmutable::parse((string) $k->activated_at)->addDays($lifetimes[$role] ?? $lifetimes['zsk']), '/zones/'.$k->zone_id);
        }

        foreach (DB::table('tls_certificates')->whereNotNull('not_after')->get(['name', 'not_after']) as $c) {
            $add('certificate', (string) $c->name, CarbonImmutable::parse((string) $c->not_after), '/security/certificates');
        }

        foreach (DB::table('personal_access_tokens')->whereNotNull('expires_at')->get(['name', 'expires_at']) as $t) {
            $add('token', (string) $t->name, CarbonImmutable::parse((string) $t->expires_at), '/profile');
        }

        usort($items, fn (array $a, array $b): int => $a['due_at'] <=> $b['due_at']);

        return $items;
    }

    /**
     * @return array{rcode: array<string, int>, protocol: array<string, int>, qtype: array<string, int>}
     */
    public function distributions(): array
    {
        $sum = ['rcode' => [], 'protocol' => [], 'qtype' => []];
        foreach ($this->stats($this->from, $this->now)->get(['by_rcode', 'by_protocol', 'by_qtype']) as $row) {
            foreach (['rcode' => $row->by_rcode, 'protocol' => $row->by_protocol, 'qtype' => $row->by_qtype] as $key => $json) {
                foreach ((array) json_decode((string) $json, true) as $value => $count) {
                    $sum[$key][(string) $value] = ($sum[$key][(string) $value] ?? 0) + (int) $count;
                }
            }
        }
        foreach ($sum as &$values) {
            arsort($values);
        }

        return $sum;
    }

    /**
     * REFUSED and DNSSEC bogus answers and refused logins in the period; RRL-limited responses are the nodes'
     * counters since their start (the heartbeat only carries cumulative values).
     *
     * @return array{rrl_limited: int, refused: int, bogus: int, logins_refused: int}
     */
    public function security(): array
    {
        $totals = $this->stats($this->from, $this->now)->selectRaw('coalesce(sum(refused), 0) AS refused, coalesce(sum(bogus), 0) AS bogus')->first();
        $rrl = $this->nodes()->whereNotNull('metrics')->pluck('metrics')
            ->sum(fn ($m): int => (int) (((array) json_decode((string) $m, true))['rrl_limited'] ?? 0));
        $logins = Schema::hasTable('login_events')
            ? DB::table('login_events')->where('result', 'failure')->where('created_at', '>=', $this->from)->count()
            : DB::table('system_logs')->where('source', 'auth')->whereIn('level', ['WARN', 'ERROR'])->where('logged_at', '>=', $this->from)->count();

        return ['rrl_limited' => (int) $rrl, 'refused' => (int) ($totals->refused ?? 0), 'bogus' => (int) ($totals->bogus ?? 0), 'logins_refused' => $logins];
    }

    /**
     * Open incidents (most severe first) and pending work (zone change requests waiting for approval).
     *
     * @return array{incidents: list<array{id: string, title: string, severity: string, created_at: string}>, pending_approvals: int}
     */
    public function attention(): array
    {
        $incidents = Incident::query()->whereIn('status', ['open', 'acknowledged'])
            ->when($this->nodeIds !== null, fn ($q) => $q->where(fn ($w) => $w->whereNull('node_id')->orWhereIn('node_id', (array) $this->nodeIds)))
            ->orderByRaw("CASE severity WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END")->latest()->limit(5)->get()
            ->map(fn (Incident $i): array => ['id' => $i->id, 'title' => $i->title, 'severity' => $i->severity->value, 'created_at' => $i->created_at->toIso8601String()])
            ->values()->all();

        return [
            'incidents' => $incidents,
            'pending_approvals' => Schema::hasTable('zone_change_requests') ? DB::table('zone_change_requests')->where('status', 'pending')->count() : 0,
        ];
    }

    /**
     * Latest 10 audit entries.
     *
     * @return list<array{description: string, subject_type: string|null, subject_id: string|null, causer: string|null, created_at: string}>
     */
    public function changes(): array
    {
        return DB::table('activity_log as a')->leftJoin('users as u', 'u.id', '=', 'a.causer_id')
            ->orderByDesc('a.created_at')->orderByDesc('a.id')->limit(10)
            ->get(['a.description', 'a.subject_type', 'a.subject_id', 'u.name as causer', 'a.created_at'])
            ->map(fn (object $a): array => [
                'description' => (string) $a->description,
                'subject_type' => $a->subject_type === null ? null : class_basename((string) $a->subject_type),
                'subject_id' => $a->subject_id === null ? null : (string) $a->subject_id,
                'causer' => $a->causer,
                'created_at' => CarbonImmutable::parse((string) $a->created_at)->toIso8601String(),
            ])->values()->all();
    }

    /**
     * Top 10 names, clients and blocked names, merged from the per node-hour top 20 lists.
     *
     * @return array{names: list<array{value: string, count: int}>, clients: list<array{value: string, count: int}>, blocked: list<array{value: string, count: int}>}
     */
    public function top(): array
    {
        $sum = ['names' => [], 'clients' => [], 'blocked' => []];
        foreach ($this->stats($this->from, $this->now)->get(['top_names', 'top_clients', 'top_blocked']) as $row) {
            foreach (['names' => $row->top_names, 'clients' => $row->top_clients, 'blocked' => $row->top_blocked] as $key => $json) {
                foreach ((array) json_decode((string) $json, true) as $value => $count) {
                    $sum[$key][(string) $value] = ($sum[$key][(string) $value] ?? 0) + (int) $count;
                }
            }
        }

        return array_map(function (array $values): array {
            arsort($values);

            return array_map(fn (string $v, int $c): array => ['value' => $v, 'count' => $c], array_keys(array_slice($values, 0, 10, true)), array_slice($values, 0, 10));
        }, $sum);
    }

    /**
     * @return array{total: int, blocked: int, cache: int, upstream: int, errors: int, latency_p95: int|null}
     */
    private function totals(CarbonImmutable $from, CarbonImmutable $to): array
    {
        $row = $this->stats($from, $to)->selectRaw(
            'coalesce(sum(total), 0) AS total, coalesce(sum(blocked), 0) AS blocked, coalesce(sum(cache), 0) AS cache, '
            .'coalesce(sum(upstream), 0) AS upstream, coalesce(sum(errors), 0) AS errors, '
            .'sum(latency_p95 * total) AS p95_weighted, sum(CASE WHEN latency_p95 IS NULL THEN 0 ELSE total END) AS p95_total'
        )->first();

        return [
            'total' => (int) ($row->total ?? 0), 'blocked' => (int) ($row->blocked ?? 0), 'cache' => (int) ($row->cache ?? 0),
            'upstream' => (int) ($row->upstream ?? 0), 'errors' => (int) ($row->errors ?? 0),
            // Weighted mean of the node-hour p95s: an approximation of the period's p95.
            'latency_p95' => (int) ($row->p95_total ?? 0) > 0 ? (int) round((float) $row->p95_weighted / (int) $row->p95_total) : null,
        ];
    }

    /**
     * Zero-filled series of the period in `bucket`-second steps.
     *
     * @return list<array{t: int, seconds: int, total: int, blocked: int, cache: int, upstream: int, errors: int, latency_p95: int|null}>
     */
    private function series(): array
    {
        $points = [];
        $start = intdiv($this->from->getTimestamp(), $this->bucket) * $this->bucket;
        for ($t = $start; $t < $this->now->getTimestamp(); $t += $this->bucket) {
            $points[$t] = ['t' => $t, 'seconds' => $this->bucket, 'total' => 0, 'blocked' => 0, 'cache' => 0, 'upstream' => 0, 'errors' => 0, 'p95w' => 0, 'p95n' => 0];
        }
        foreach ($this->stats(CarbonImmutable::createFromTimestamp($start, 'UTC'), $this->now)->get(['bucket', 'total', 'blocked', 'cache', 'upstream', 'errors', 'latency_p95']) as $row) {
            $t = intdiv(CarbonImmutable::parse((string) $row->bucket, 'UTC')->getTimestamp(), $this->bucket) * $this->bucket;
            if (! isset($points[$t])) {
                continue;
            }
            foreach (['total', 'blocked', 'cache', 'upstream', 'errors'] as $k) {
                $points[$t][$k] += (int) $row->{$k};
            }
            if ($row->latency_p95 !== null) {
                $points[$t]['p95w'] += (int) $row->latency_p95 * (int) $row->total;
                $points[$t]['p95n'] += (int) $row->total;
            }
        }

        return array_values(array_map(fn (array $p): array => [
            't' => $p['t'], 'seconds' => $p['seconds'], 'total' => $p['total'], 'blocked' => $p['blocked'], 'cache' => $p['cache'],
            'upstream' => $p['upstream'], 'errors' => $p['errors'], 'latency_p95' => $p['p95n'] > 0 ? (int) round($p['p95w'] / $p['p95n']) : null,
        ], $points));
    }

    private function stats(CarbonImmutable $from, CarbonImmutable $to): Builder
    {
        // An hour bucket counts when it starts inside the window (its partial overlap is not split).
        return DB::table('query_stats_hourly')->where('bucket', '>=', $from->startOfHour())->where('bucket', '<', $to)
            ->when($this->nodeIds !== null, fn (Builder $q) => $q->whereIn('node_id', (array) $this->nodeIds));
    }

    private function nodes(): Builder
    {
        return DB::table('nodes')->when($this->nodeIds !== null, fn (Builder $q) => $q->whereIn('id', (array) $this->nodeIds));
    }

    private static function share(int $part, int $whole): ?float
    {
        return $whole > 0 ? round(100 * $part / $whole, 1) : null;
    }

    /**
     * shortcut: reads another module's settings group from the settings table (no read contract), with its default.
     */
    private static function setting(string $group, string $name, mixed $default): mixed
    {
        $payload = DB::table('settings')->where('group', $group)->where('name', $name)->value('payload');

        return $payload === null ? $default : json_decode((string) $payload, true);
    }
}
