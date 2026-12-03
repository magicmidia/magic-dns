<?php

declare(strict_types=1);

namespace Modules\Telemetry\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\Models\Integration;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Control Plane Prometheus metrics (docs/11 §7), text exposition format 0.0.4.
 */
final class MetricsController
{
    private const array NODE_STATES = ['pending', 'online', 'degraded', 'offline', 'isolated', 'maintenance'];

    public function __invoke(Request $request, QueryLogRepository $logs): Response
    {
        // Static token (env) and/or the Prometheus integration's token, limited to its networks (docs/16 C29).
        $prometheus = Integration::ofType('prometheus');
        $integrationToken = $prometheus !== null && $prometheus->enabled ? (string) ($prometheus->config['token'] ?? '') : '';
        $token = (string) config('telemetry.metrics_token');
        abort_if($token === '' && $integrationToken === '', 404);
        $bearer = (string) $request->bearerToken();
        $viaIntegration = $integrationToken !== '' && hash_equals($integrationToken, $bearer);
        abort_unless($viaIntegration || ($token !== '' && hash_equals($token, $bearer)), 401);
        $networks = $viaIntegration ? array_values((array) ($prometheus->config['networks'] ?? [])) : [];
        abort_if($networks !== [] && ! IpUtils::checkIp((string) $request->ip(), $networks), 403);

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

        if ($viaIntegration && ($prometheus->config['labels'] ?? []) !== []) {
            $lines = self::withLabels($lines, (array) $prometheus->config['labels']);
        }

        return response(implode("\n", $lines)."\n", 200, ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8']);
    }

    /**
     * Constant labels (`key=value`) added to every sample.
     *
     * @param  list<string>  $lines
     * @param  array<int|string, mixed>  $labels
     * @return list<string>
     */
    private static function withLabels(array $lines, array $labels): array
    {
        $extra = [];
        foreach ($labels as $label) {
            [$key, $value] = array_pad(explode('=', (string) $label, 2), 2, '');
            if (preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $key) === 1) {
                $extra[] = sprintf('%s="%s"', $key, self::label($value));
            }
        }
        if ($extra === []) {
            return $lines;
        }

        return array_map(function (string $line) use ($extra): string {
            if (str_starts_with($line, '#') || preg_match('/^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (.*)$/', $line, $m) !== 1) {
                return $line;
            }

            return $m[1].'{'.implode(',', [...$extra, ...($m[3] !== '' ? [$m[3]] : [])]).'} '.$m[4];
        }, $lines);
    }

    private static function label(string $value): string
    {
        return addcslashes($value, "\\\"\n");
    }
}
