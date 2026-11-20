<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\Incident;

/**
 * Control Plane Prometheus metrics (docs/11 §7), text exposition format 0.0.4.
 */
final class MetricsController
{
    private const array NODE_STATES = ['pending', 'online', 'degraded', 'offline', 'isolated', 'maintenance'];

    public function __invoke(Request $request, QueryLogRepository $logs): Response
    {
        $token = (string) config('telemetry.metrics_token');
        abort_if($token === '', 404);
        abort_unless(hash_equals($token, (string) $request->bearerToken()), 401);

        $incidents = Incident::query()->whereIn('status', ['open', 'acknowledged'])
            ->selectRaw('severity, count(*) AS count')->groupBy('severity')->pluck('count', 'severity');
        // shortcut: reads Nodes' table directly (no Nodes read contract yet).
        $nodes = DB::table('nodes')->selectRaw('status, count(*) AS count')->groupBy('status')->pluck('count', 'status');

        $lines = ['# HELP magicdns_incidents_open Open or acknowledged incidents by severity.', '# TYPE magicdns_incidents_open gauge'];
        foreach (Severity::cases() as $severity) {
            $lines[] = sprintf('magicdns_incidents_open{severity="%s"} %d', $severity->value, (int) ($incidents[$severity->value] ?? 0));
        }

        $lines[] = '# HELP magicdns_nodes Registered nodes by state.';
        $lines[] = '# TYPE magicdns_nodes gauge';
        foreach (self::NODE_STATES as $state) {
            $lines[] = sprintf('magicdns_nodes{state="%s"} %d', $state, (int) ($nodes[$state] ?? 0));
        }

        $lines[] = '# HELP magicdns_logged_queries_5m Queries logged in the last 5 minutes by source and rcode.';
        $lines[] = '# TYPE magicdns_logged_queries_5m gauge';
        foreach ($logs->countsBySourceAndRcode(now()->subMinutes(5)) as $row) {
            $lines[] = sprintf('magicdns_logged_queries_5m{source="%s",rcode="%s"} %d', self::label($row['source']), self::label($row['rcode']), $row['count']);
        }

        return response(implode("\n", $lines)."\n", 200, ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8']);
    }

    private static function label(string $value): string
    {
        return addcslashes($value, "\\\"\n");
    }
}
