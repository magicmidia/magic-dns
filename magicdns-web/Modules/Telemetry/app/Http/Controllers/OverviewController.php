<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Models\Incident;

/**
 * Tela 1 (docs/04): "Is DNS healthy, fast and protected right now?".
 */
final class OverviewController
{
    /** window => [seconds, bucket seconds] (30–96 points per chart). */
    public const array WINDOWS = [
        '15m' => [900, 30],
        '1h' => [3600, 60],
        '6h' => [21600, 300],
        '24h' => [86400, 900],
        '7d' => [604800, 7200],
    ];

    public function __invoke(Request $request, QueryLogRepository $logs): Response
    {
        if (! ($request->user()?->can(Permission::TelemetryView->value) ?? false)) {
            return Inertia::render('Telemetry::Overview', ['allowed' => false]);
        }

        $window = array_key_exists((string) $request->query('window'), self::WINDOWS) ? (string) $request->query('window') : '1h';
        [$seconds, $bucket] = self::WINDOWS[$window];
        $now = now();
        $since = $now->copy()->subSeconds($seconds);

        $lastMinute = $logs->totals($now->copy()->subMinute());
        $lastFive = $logs->totals($now->copy()->subMinutes(5));
        $recursive = $lastFive['cache'] + $lastFive['upstream'];

        // shortcut: reads Nodes' table directly (no Nodes read contract yet).
        $nodes = DB::table('nodes')->orderBy('name')->get(['id', 'name', 'status', 'driver_type'])
            ->map(fn (object $n): array => ['id' => $n->id, 'name' => $n->name, 'status' => $n->status, 'driver' => $n->driver_type])->values();

        $open = Incident::query()->whereIn('status', ['open', 'acknowledged'])
            ->selectRaw('severity, count(*) AS count')->groupBy('severity')->pluck('count', 'severity');

        return Inertia::render('Telemetry::Overview', [
            'allowed' => true,
            'window' => $window,
            'windows' => array_keys(self::WINDOWS),
            'bucketSeconds' => $bucket,
            'kpis' => [
                'nodes' => $nodes,
                'qps' => round($lastMinute['total'] / 60, 1),
                'ipv4' => $lastMinute['ipv4'],
                'ipv6' => $lastMinute['ipv6'],
                // Cache hit = answers from cache among the ones that needed recursion/forwarding.
                'cache_hit' => $recursive > 0 ? round(100 * $lastFive['cache'] / $recursive, 1) : null,
                'blocked' => $lastFive['total'] > 0 ? round(100 * $lastFive['blocked'] / $lastFive['total'], 1) : null,
                'incidents' => ['crit' => (int) ($open['crit'] ?? 0), 'warn' => (int) ($open['warn'] ?? 0), 'info' => (int) ($open['info'] ?? 0)],
            ],
            'series' => $logs->timeSeries($since, $now, $bucket),
            'top' => [
                'domains' => $logs->topDomains($since),
                'blocked' => $logs->topDomains($since, blockedOnly: true),
                'clients' => $logs->topClients($since),
            ],
            'can' => ['filter' => $request->user()->can(Permission::FilteringManage->value)],
        ]);
    }
}
