<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\ClusterScope;
use Modules\Core\Enums\Permission;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Support\DashboardStats;
use Modules\Telemetry\Support\OverviewKpis;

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

    public function __invoke(Request $request, QueryLogRepository $logs, OverviewKpis $kpis, ClusterScope $clusters): Response
    {
        if (! ($request->user()?->can(Permission::TelemetryView->value) ?? false)) {
            return Inertia::render('Telemetry::Overview', ['allowed' => false]);
        }

        $window = array_key_exists((string) $request->query('window'), self::WINDOWS) ? (string) $request->query('window') : '1h';
        [$seconds, $bucket] = self::WINDOWS[$window];
        $now = now();
        $since = $now->copy()->subSeconds($seconds);

        /** @var User $user */
        $user = $request->user();
        // Global cluster filter (docs/16 C14): `?cluster=` wins over the saved preference.
        $requested = $request->query('cluster');
        $nodeIds = $clusters->nodeIds($clusters->selected($user, is_string($requested) ? $requested : null));

        return Inertia::render('Telemetry::Overview', [
            'allowed' => true,
            'window' => $window,
            'windows' => array_keys(self::WINDOWS),
            'bucketSeconds' => $bucket,
            'kpis' => $kpis->compute($nodeIds, $now),
            'series' => $logs->timeSeries($since, $now, $bucket, $nodeIds),
            'top' => [
                'domains' => $logs->topDomains($since, nodeIds: $nodeIds),
                'blocked' => $logs->topDomains($since, blockedOnly: true, nodeIds: $nodeIds),
                'clients' => $logs->topClients($since, nodeIds: $nodeIds),
            ],
            // M-DASH blocks (docs/16 C33): 24 h / 7 d / 30 d from query_stats_hourly (`?period=`).
            'dashboard' => (new DashboardStats(array_key_exists((string) $request->query('period'), DashboardStats::PERIODS) ? (string) $request->query('period') : '24h', $nodeIds))->all(),
            'can' => ['filter' => $request->user()->can(Permission::FilteringManage->value)],
        ]);
    }
}
