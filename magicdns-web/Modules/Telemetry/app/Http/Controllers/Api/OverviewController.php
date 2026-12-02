<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers\Api;

use Dedoc\Scramble\Attributes\QueryParameter;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Modules\Core\Contracts\ClusterScope;
use Modules\Telemetry\Http\Resources\IncidentResource;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Support\OverviewKpis;

/**
 * GET /api/v1/overview (docs/16 C16): the Overview KPIs (with 24 h variation) and the open alerts; base of the TUI
 * remote mode.
 */
final class OverviewController
{
    #[QueryParameter('filter[cluster]', description: 'Cluster ULID (only its nodes).', type: 'string')]
    #[QueryParameter('filter[node]', description: 'Node ULID or name: `metrics` of that node only.', type: 'string')]
    public function __invoke(Request $request, OverviewKpis $kpis, ClusterScope $clusters): JsonResponse
    {
        $cluster = $request->input('filter.cluster');
        $selected = $clusters->selected($request->user(), is_string($cluster) ? $cluster : null, usePreference: false);
        $nodeIds = $clusters->nodeIds($selected);
        $computed = $kpis->compute($nodeIds);

        $alerts = Incident::query()->withNames()->whereIn('status', ['open', 'acknowledged'])
            ->when($nodeIds !== null, fn ($q) => $q->whereIn('incidents.node_id', (array) $nodeIds))
            ->orderByRaw("CASE severity WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END")
            ->latest()->limit(50)->get();

        return response()->json(['data' => [
            'version' => config('app.version'),
            'cluster' => $selected,
            'cache_hit_ratio' => $computed['cache_hit'] === null ? null : round($computed['cache_hit'] / 100, 4),
            'metrics' => self::metrics($nodeIds, $request->input('filter.node')),
            'kpis' => $computed,
            'alerts' => IncidentResource::collection($alerts)->resolve($request),
        ]]);
    }

    /**
     * NodeMetrics (heartbeat, docs/16 §2.2) of one node (`filter[node]`) or aggregated over the nodes in scope:
     * rates, CPU and RSS summed; latencies and percentages = worst node; io_backend only when single-valued.
     *
     * @param  list<string>|null  $nodeIds
     * @return array<string, int|float|string|null>
     */
    private static function metrics(?array $nodeIds, mixed $node): array
    {
        // shortcut: reads Nodes' table directly (no Nodes read contract yet), like OverviewKpis.
        $rows = DB::table('nodes')
            ->when($nodeIds !== null, fn ($q) => $q->whereIn('id', (array) $nodeIds))
            ->when(is_string($node) && $node !== '', fn ($q) => $q->where(Str::isUlid((string) $node) ? 'id' : 'name', Str::isUlid((string) $node) ? strtolower((string) $node) : $node))
            ->whereNotNull('metrics')->pluck('metrics')
            ->map(fn (mixed $json): array => is_string($json) ? (array) json_decode($json, true) : [])->all();

        $sum = fn (string $key): float => round(array_sum(array_map(fn (array $m): float => (float) ($m[$key] ?? 0), $rows)), 2);
        $max = fn (string $key): ?float => $rows === [] ? null : max(array_map(fn (array $m): float => (float) ($m[$key] ?? 0), $rows));
        $backends = array_values(array_unique(array_filter(array_map(fn (array $m): string => (string) ($m['io_backend'] ?? ''), $rows))));

        return [
            'nodes' => count($rows),
            'qps' => $sum('qps'),
            'qps_ipv4' => $sum('qps_ipv4'),
            'qps_ipv6' => $sum('qps_ipv6'),
            'latency_p50_us' => ($v = $max('latency_p50_us')) === null ? null : (int) $v,
            'latency_p99_us' => ($v = $max('latency_p99_us')) === null ? null : (int) $v,
            'drop_percent' => $max('drop_percent'),
            'blocked_percent' => $max('blocked_percent'),
            'cpu_percent' => $sum('cpu_percent'),
            'rss_bytes' => (int) $sum('rss_bytes'),
            'io_backend' => count($backends) === 1 ? $backends[0] : null,
        ];
    }
}
