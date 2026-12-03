<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Illuminate\Support\Facades\DB;
use Modules\Nodes\Actions\UpdateNodeProfileAction;
use Modules\Nodes\Jobs\MonitorNodesJob;
use Modules\Nodes\Models\Node;
use Modules\Nodes\Models\NodeSetting;
use Modules\Nodes\Models\NodeZoneSync;

/**
 * Server detail page (M-SRV, docs/16 C32): KPIs (QPS, latency, zones, 30-day availability) and the cards
 * identification, role/scope, connection, listen protocols, zone transfer, zones served or forwarding, monitoring.
 */
final readonly class NodeDetail
{
    public function __construct(private NodeDriver $nodeDriver) {}

    /**
     * @return array<string, mixed>
     */
    public function for(Node $node): array
    {
        $node->loadMissing(['cluster:id,name', 'nodeConfig']);
        $config = $node->nodeConfig->config ?? [];
        // shortcut: joins Zones' table directly for names/serials (no Zones read contract yet), like the Topology page.
        $zones = NodeZoneSync::query()->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')
            ->where('node_zone_sync.node_id', $node->id)->orderBy('zones.name')
            ->get(['node_zone_sync.zone_id', 'zones.name as zone_name', 'zones.serial as zone_serial', 'node_zone_sync.synced_serial', 'node_zone_sync.status', 'node_zone_sync.lag_ms', 'node_zone_sync.synced_at', 'node_zone_sync.details'])
            ->map(fn (NodeZoneSync $s): array => [
                'zone_id' => $s->zone_id, 'zone' => $s->getAttribute('zone_name'), 'zone_serial' => (int) $s->getAttribute('zone_serial'),
                'synced_serial' => $s->synced_serial, 'status' => $s->status->value, 'lag_ms' => $s->lag_ms, 'synced_at' => $s->synced_at?->toIso8601ZuluString(),
                // What the engine could not apply on the last sync (D16).
                'warnings' => $s->details['warnings'] ?? [],
            ])->values()->all();
        $metrics = $node->metrics ?? [];
        $state = $node->monitoring_state ?? [];

        return [
            'kpis' => [
                'qps' => isset($metrics['qps']) ? round((float) $metrics['qps'], 1) : null,
                'latency_p50_us' => $metrics['latency_p50_us'] ?? null,
                'latency_p99_us' => $metrics['latency_p99_us'] ?? null,
                'zones' => count($zones),
                'availability_30d' => self::availability($node->id),
                'uptime_secs' => isset($metrics['uptime_secs']) ? (int) $metrics['uptime_secs'] : null,
            ],
            // Last heartbeat NodeMetrics as sent (uptime_secs, rrl_limited, refused…).
            'metrics' => $metrics,
            'identification' => [
                'id' => $node->id, 'name' => $node->name, 'label' => $node->label, 'ipv4' => $node->getAttribute('ipv4'),
                'ipv6' => $node->getAttribute('ipv6'), 'location' => $node->location, 'environment' => $node->environment,
                'cluster' => $node->cluster === null ? null : ['id' => $node->cluster->id, 'name' => $node->cluster->name],
                'driver' => $node->driver_type, 'version' => $node->version,
            ],
            'role' => [
                'role' => $node->getAttribute('role'), 'sync_mode' => $node->sync_mode, 'external' => $node->isExternal(),
                'server_roles' => $node->server_roles,
                'capabilities' => $this->nodeDriver->capabilities($node),
            ],
            'connection' => [
                'status' => $node->status->getValue(), 'endpoint' => $node->endpoint, 'last_heartbeat_at' => $node->last_heartbeat_at?->toIso8601ZuluString(),
                'isolation' => $node->isolated_at === null ? null : ['reason' => $node->isolation_reason, 'isolated_at' => $node->isolated_at->toIso8601ZuluString()],
                'config' => $node->configSummary(),
            ],
            // Resolved node configuration (C6); null = the section is not managed by the panel (TOML or external engine).
            'protocols' => $config['listen'] ?? null,
            'transfer' => $config['transfer'] ?? null,
            'forwarding' => $config['recursion'] ?? null,
            // As declared on the server form (M-SRV): informative for external engines; on magic-dnsd the applicable
            // fields live in the sections above.
            'service' => $node->service,
            // What the server form edits from: the stored sections (node > cluster > global) with `acl:<name>` intact.
            'raw_sections' => $node->isExternal() ? null : self::rawSections($node),
            'zones' => $zones,
            'monitoring' => [
                'enabled' => $node->monitoring !== null,
                'settings' => [...MonitorNodesJob::defaults(), ...($node->monitoring ?? [])],
                'failures' => (int) ($state['failures'] ?? 0),
                'checked_at' => $state['checked_at'] ?? null,
                'last_error' => $state['last_error'] ?? null,
                'withdrawn_at' => $state['withdrawn_at'] ?? null,
                'withdrawn' => $state['withdrawn'] ?? [],
            ],
            'alerts' => $node->alerts ?? [],
            // D16: filter rules the node ignored and the warnings of the last external filter sync.
            'filter' => ['warnings' => $node->filter_warnings ?? [], 'sync_warnings' => $node->filter_sync['warnings'] ?? []],
        ];
    }

    /**
     * Sections of the server form as stored at the nearest scope that sets them (unexpanded); null = TOML.
     *
     * @return array<string, array<string, mixed>|null>
     */
    public static function rawSections(Node $node): array
    {
        $order = ['node:'.$node->id => 0, 'cluster:'.$node->cluster_id => 1, 'global:' => 2];
        $settings = NodeSetting::query()->whereIn('section', UpdateNodeProfileAction::CONFIG_SECTIONS)->get()
            ->filter(fn (NodeSetting $s): bool => isset($order[$s->scope_type.':'.$s->scope_id]))
            ->sortBy(fn (NodeSetting $s): int => $order[$s->scope_type.':'.$s->scope_id]);
        $out = [];
        foreach (UpdateNodeProfileAction::CONFIG_SECTIONS as $section) {
            $out[$section] = $settings->firstWhere('section', $section)?->config;
        }

        return $out;
    }

    /**
     * Share (%) of the 5-minute health samples of the last 30 days in which the node was online; null without samples.
     */
    public static function availability(string $nodeId): ?float
    {
        $row = DB::table('node_health_samples')->where('node_id', $nodeId)->where('bucket', '>=', now()->subDays(30))
            ->selectRaw('count(*) AS total, sum(CASE WHEN online THEN 1 ELSE 0 END) AS up')->first();

        return (int) ($row->total ?? 0) > 0 ? round(100 * (int) $row->up / (int) $row->total, 2) : null;
    }
}
