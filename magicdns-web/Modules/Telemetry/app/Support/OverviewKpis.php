<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support;

use Carbon\CarbonInterface;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Models\Incident;

/**
 * KPIs of the Overview (Tela 1) and of `GET /api/v1/overview` (docs/16 C16/C17), optionally narrowed to the nodes of
 * the selected cluster, with the % change against the same window 24 h earlier (null = no baseline).
 */
final readonly class OverviewKpis
{
    public function __construct(private QueryLogRepository $logs) {}

    /**
     * @param  list<string>|null  $nodeIds
     * @return array{nodes: list<array{id: string, name: string, status: string, driver: string}>, qps: float, ipv4: int, ipv6: int, cache_hit: float|null, blocked: float|null, incidents: array{crit: int, warn: int, info: int}, delta: array<string, float|null>}
     */
    public function compute(?array $nodeIds, ?CarbonInterface $now = null): array
    {
        $now ??= now();
        $lastMinute = $this->logs->totals($now->copy()->subMinute(), $nodeIds);
        $lastFive = $this->logs->totals($now->copy()->subMinutes(5), $nodeIds);
        $cacheHit = self::cacheHit($lastFive['cache'], $lastFive['upstream']);
        $blocked = self::share($lastFive['blocked'], $lastFive['total']);

        // shortcut: reads Nodes' tables directly (no Nodes read contract yet).
        $nodes = DB::table('nodes')->when($nodeIds !== null, fn ($q) => $q->whereIn('id', (array) $nodeIds))
            ->orderBy('name')->get(['id', 'name', 'status', 'driver_type'])
            ->map(fn (object $n): array => ['id' => (string) $n->id, 'name' => (string) $n->name, 'status' => (string) $n->status, 'driver' => (string) $n->driver_type])
            ->values()->all();
        $incidents = $this->incidents($nodeIds);

        // Same 1-minute/5-minute windows one day earlier (bucketed series: no `until` on totals()).
        $dayAgo = $now->copy()->subDay();
        $baseQps = array_sum(array_column($this->logs->timeSeries($dayAgo->copy()->subMinute(), $dayAgo, 60, $nodeIds), 'total')) / 60;
        $baseFive = $this->logs->timeSeries($dayAgo->copy()->subMinutes(5), $dayAgo, 300, $nodeIds);
        $baseOnline = DB::table('node_health_samples')
            ->when($nodeIds !== null, fn ($q) => $q->whereIn('node_id', (array) $nodeIds))
            ->where('bucket', '>', $dayAgo->copy()->subMinutes(5))->where('bucket', '<=', $dayAgo)
            ->where('online', true)->distinct()->count('node_id');
        $baseIncidents = Incident::query()->whereIn('status', ['open', 'acknowledged', 'resolved'])
            ->when($nodeIds !== null, fn ($q) => $q->whereIn('node_id', (array) $nodeIds))
            ->where('created_at', '<=', $dayAgo)
            ->where(fn ($q) => $q->whereNull('resolved_at')->orWhere('resolved_at', '>', $dayAgo))
            ->count();
        $online = count(array_filter($nodes, fn (array $n): bool => $n['status'] === 'online'));

        return [
            'nodes' => $nodes,
            'qps' => round($lastMinute['total'] / 60, 1),
            'ipv4' => $lastMinute['ipv4'],
            'ipv6' => $lastMinute['ipv6'],
            'cache_hit' => $cacheHit,
            'blocked' => $blocked,
            'incidents' => $incidents,
            'delta' => [
                'nodes' => self::change($online, $baseOnline),
                'qps' => self::change($lastMinute['total'] / 60, $baseQps),
                'cache_hit' => self::change($cacheHit, self::cacheHit(array_sum(array_column($baseFive, 'cache')), array_sum(array_column($baseFive, 'upstream')))),
                'blocked' => self::change($blocked, self::share(array_sum(array_column($baseFive, 'blocked')), array_sum(array_column($baseFive, 'total')))),
                'incidents' => self::change(array_sum($incidents), $baseIncidents),
            ],
        ];
    }

    /**
     * Open/acknowledged incidents by severity.
     *
     * @param  list<string>|null  $nodeIds
     * @return array{crit: int, warn: int, info: int}
     */
    public function incidents(?array $nodeIds): array
    {
        $open = Incident::query()->whereIn('status', ['open', 'acknowledged'])
            ->when($nodeIds !== null, fn ($q) => $q->whereIn('node_id', (array) $nodeIds))
            ->selectRaw('severity, count(*) AS count')->groupBy('severity')->pluck('count', 'severity');

        return ['crit' => (int) ($open['crit'] ?? 0), 'warn' => (int) ($open['warn'] ?? 0), 'info' => (int) ($open['info'] ?? 0)];
    }

    /** % change; null without a baseline (no data 24 h ago). */
    public static function change(float|int|null $current, float|int|null $base): ?float
    {
        if ($current === null || $base === null || $base == 0) {
            return null;
        }

        return round(100 * ($current - $base) / $base, 1);
    }

    /** Cache hit = answers from cache among the ones that needed recursion/forwarding. */
    private static function cacheHit(int|float $cache, int|float $upstream): ?float
    {
        return $cache + $upstream > 0 ? round(100 * $cache / ($cache + $upstream), 1) : null;
    }

    private static function share(int|float $part, int|float $total): ?float
    {
        return $total > 0 ? round(100 * $part / $total, 1) : null;
    }
}
