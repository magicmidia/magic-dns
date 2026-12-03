<?php

declare(strict_types=1);

namespace Modules\Filtering\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Inertia\Inertia;
use Inertia\Response;
use Modules\Core\Contracts\NodeSearch;
use Modules\Core\Enums\Permission;
use Modules\Filtering\Models\Blocklist;
use Modules\Filtering\Models\FilterPolicy;
use Modules\Filtering\Models\FilterRewrite;
use Modules\Telemetry\Contracts\QueryLogRepository;

/**
 * Internal DNS screen (docs/16 C40, M-DNS-INT): 24 h KPIs and top clients, rewrites with target nodes and client group,
 * encrypted upstreams and the recursion switches. Upstreams and switches are the global `recursion` section of C6,
 * saved through `PUT settings/node-config/recursion`.
 */
final class InternalDnsController
{
    public function index(Request $request, QueryLogRepository $logs, NodeSearch $nodes): Response
    {
        $since = now()->subDay();
        // shortcut: reads Nodes' node_settings/nodes directly (no Nodes read contract yet), like ZoneSettingsController.
        $recursion = DB::table('node_settings')->where('scope_type', 'global')->where('section', 'recursion')->value('config');
        $recursion = $recursion === null ? null : (array) json_decode((string) $recursion, true);

        return Inertia::render('Filtering::InternalDns', [
            'kpis' => [...$logs->totals($since), 'clients' => $logs->distinctClients($since)],
            'topClients' => $logs->topClients($since, 10),
            // M-INT "Listas de bloqueio": the existing blocklists with their switch (PUT filtering/blocklists/{id}/enabled).
            'blocklists' => Blocklist::query()->orderBy('name')->get(['id', 'name', 'enabled', 'rules_count', 'last_fetched_at', 'last_error']),
            'rewrites' => FilterRewrite::query()->orderBy('domain')->get()->map(fn (FilterRewrite $r): array => $r->summary())->values(),
            'policies' => FilterPolicy::query()->orderBy('priority')->orderBy('name')->get(['id', 'name']),
            'nodes' => array_map(fn (array $n): array => ['id' => $n['id'], 'name' => $n['name']], $nodes->search($request->user(), '', 500)),
            'recursion' => $recursion,
            'upstreams' => self::upstreams($recursion),
            'can' => [
                'manage' => $request->user()?->can(Permission::FilteringManage->value) ?? false,
                'configure' => $request->user()?->can(Permission::SettingsManage->value) ?? false,
            ],
        ]);
    }

    /**
     * Configured upstreams with their health from the nodes' `upstream_down` alerts (docs/16 P6) and from the last
     * heartbeat's `metrics.upstreams` (C36: a failed exchange, such as a wrong SPKI pin, marks the node in `down_on`).
     * `latency_ms` = mean smoothed RTT of the nodes whose last exchange with that target succeeded; null when none.
     *
     * @param  array<string, mixed>|null  $recursion
     * @return list<array{target: string, protocol: string, spki_pin: string|null, strict: bool, down_on: list<string>, latency_ms: float|null}>
     */
    private static function upstreams(?array $recursion): array
    {
        $down = [];
        $rtts = [];
        foreach (DB::table('nodes')->where(fn ($q) => $q->whereNotNull('alerts')->orWhereNotNull('metrics'))->get(['name', 'alerts', 'metrics']) as $node) {
            foreach ((array) json_decode((string) $node->alerts, true) as $alert) {
                if (is_array($alert) && ($alert['kind'] ?? null) === 'upstream_down') {
                    $down[(string) ($alert['subject'] ?? '')][] = (string) $node->name;
                }
            }
            foreach ((array) (((array) json_decode((string) $node->metrics, true))['upstreams'] ?? []) as $u) {
                if (! is_array($u)) {
                    continue;
                }
                $target = (string) ($u['target'] ?? '');
                if (($u['healthy'] ?? true) === false) {
                    $down[$target][] = (string) $node->name;
                } elseif ((int) ($u['rtt_us'] ?? 0) > 0) {
                    $rtts[$target][] = (int) $u['rtt_us'];
                }
            }
        }

        $upstreams = [];
        foreach ((array) ($recursion['upstreams'] ?? []) as $u) {
            $target = is_array($u) ? (string) ($u['target'] ?? '') : (is_string($u) ? $u : '');
            $upstreams[] = [
                'target' => $target,
                'protocol' => match (strtolower((string) strstr($target, '://', true))) {
                    'tls' => 'dot', 'https' => 'doh', 'quic' => 'doq', 'h3' => 'doh3', default => 'udp'
                },
                'spki_pin' => is_array($u) && is_string($u['spki_pin'] ?? null) ? $u['spki_pin'] : null,
                'strict' => (bool) ($recursion['strict_tls'] ?? false),
                'down_on' => array_values(array_unique($down[$target] ?? [])),
                'latency_ms' => isset($rtts[$target]) ? round(array_sum($rtts[$target]) / count($rtts[$target]) / 1000, 1) : null,
            ];
        }

        return $upstreams;
    }
}
