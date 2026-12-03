<?php

declare(strict_types=1);

namespace Modules\Telemetry\Support\Integrations;

use Illuminate\Support\Facades\DB;
use Modules\Telemetry\Models\Integration;
use RuntimeException;
use Throwable;

/**
 * Push side of the Zabbix and Grafana integrations (docs/16 C29). Zabbix: one host per node and per zone with trapper
 * items, values pushed with `history.push` (Zabbix 7.0+). Grafana: data source + MagicDNS dashboard in the configured
 * folder, and an annotation per zone publication.
 */
final class IntegrationSync
{
    /** Trapper items: key => [name, value_type (0 float, 3 unsigned), units]. */
    private const array NODE_ITEMS = [
        'magicdns.available' => ['Available', 3, ''],
        'magicdns.qps' => ['Queries per second', 0, 'qps'],
        'magicdns.latency_p99' => ['Latency p99', 0, 's'],
        'magicdns.sync_lag' => ['Sync lag', 0, 's'],
    ];

    private const array ZONE_ITEMS = [
        'magicdns.synced' => ['Nodes synced', 3, ''],
        'magicdns.nodes' => ['Nodes', 3, ''],
        'magicdns.sync_lag' => ['Sync lag', 0, 's'],
    ];

    public const string GRAFANA_UID = 'magicdns';

    /**
     * Runs the type's sync and records last_sync_at/last_error; null = ok, else the reason.
     */
    public static function run(Integration $integration): ?string
    {
        try {
            match ($integration->type) {
                'zabbix' => self::zabbix($integration->config),
                'grafana' => self::grafana($integration->config),
                default => null,
            };
            $error = null;
        } catch (Throwable $e) {
            $error = mb_substr($e->getMessage(), 0, 1000);
        }
        $integration->forceFill(['last_error' => $error, 'last_sync_at' => $error === null ? now() : $integration->last_sync_at])->save();

        return $error;
    }

    /**
     * Grafana annotation of a zone publication; failures only land in last_error.
     */
    public static function annotate(string $zone, int $serial): void
    {
        $grafana = Integration::ofType('grafana');
        if ($grafana === null || ! $grafana->enabled || ! ($grafana->config['annotations'] ?? false)) {
            return;
        }
        try {
            IntegrationTypes::http($grafana->config['token'] ?? null, self::base($grafana->config))->post(self::base($grafana->config).'/api/annotations', [
                'dashboardUID' => self::GRAFANA_UID, 'time' => now()->getTimestampMs(), 'tags' => ['magicdns', 'publish', $zone],
                'text' => __('Zone :zone published (serial :serial)', ['zone' => $zone, 'serial' => (string) $serial]),
            ])->throw();
        } catch (Throwable $e) {
            $grafana->forceFill(['last_error' => mb_substr($e->getMessage(), 0, 1000)])->save();
        }
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private static function zabbix(array $config): void
    {
        $url = self::base($config).'/api_jsonrpc.php';
        /** @return array<mixed> */
        $call = function (string $method, array $params) use ($config, $url): array {
            $body = IntegrationTypes::http($config['token'] ?? null, $url)->post($url, ['jsonrpc' => '2.0', 'method' => $method, 'params' => $params, 'id' => 1])->throw()->json();
            if (! is_array($body) || ! is_array($body['result'] ?? null)) {
                throw new RuntimeException(__('Zabbix refused the token: :error', ['error' => (string) ($body['error']['data'] ?? $body['error']['message'] ?? '?')]));
            }

            return $body['result'];
        };

        // shortcut: reads Nodes' and Zones' tables directly (no read contract yet), like MetricsController.
        $lags = DB::table('node_zone_sync')->groupBy('node_id')->selectRaw('node_id, max(lag_ms) AS lag')->pluck('lag', 'node_id');
        $hosts = [];
        foreach (DB::table('nodes')->orderBy('name')->get(['id', 'name', 'status', 'metrics']) as $node) {
            $metrics = (array) json_decode((string) $node->metrics, true);
            $hosts[self::host('node', $node->name)] = [self::NODE_ITEMS, [
                'magicdns.available' => in_array($node->status, ['online', 'degraded'], true) ? 1 : 0,
                'magicdns.qps' => (float) ($metrics['qps'] ?? 0),
                'magicdns.latency_p99' => ((int) ($metrics['latency_p99_us'] ?? 0)) / 1_000_000,
                'magicdns.sync_lag' => ((int) ($lags[$node->id] ?? 0)) / 1000,
            ]];
        }
        $zones = DB::table('node_zone_sync')->join('zones', 'zones.id', '=', 'node_zone_sync.zone_id')->groupBy('zones.name')->orderBy('zones.name')
            ->selectRaw("zones.name, count(*) AS total, sum(CASE WHEN node_zone_sync.status = 'synced' THEN 1 ELSE 0 END) AS synced, max(node_zone_sync.lag_ms) AS lag")->get();
        foreach ($zones as $zone) {
            $hosts[self::host('zone', $zone->name)] = [self::ZONE_ITEMS, [
                'magicdns.synced' => (int) $zone->synced, 'magicdns.nodes' => (int) $zone->total, 'magicdns.sync_lag' => ((int) $zone->lag) / 1000,
            ]];
        }
        if ($hosts === []) {
            return;
        }

        // Host group, then missing hosts and items.
        $group = ($config['host_group'] ?? '') !== '' ? (string) $config['host_group'] : 'MagicDNS';
        $groupId = $call('hostgroup.get', ['filter' => ['name' => [$group]], 'output' => ['groupid']])[0]['groupid']
            ?? $call('hostgroup.create', ['name' => $group])['groupids'][0];
        $existing = collect($call('host.get', ['filter' => ['host' => array_keys($hosts)], 'output' => ['hostid', 'host'], 'selectItems' => ['key_']]))->keyBy('host');
        $missing = array_values(array_diff(array_keys($hosts), $existing->keys()->all()));
        $ids = $existing->map(fn (array $h): string => (string) $h['hostid'])->all();
        if ($missing !== []) {
            $created = $call('host.create', array_map(fn (string $host): array => ['host' => $host, 'groups' => [['groupid' => $groupId]]], $missing))['hostids'];
            $ids += array_combine($missing, array_map('strval', $created));
        }
        $items = [];
        foreach ($hosts as $host => [$definitions]) {
            $have = array_column($existing[$host]['items'] ?? [], 'key_');
            foreach (array_diff_key($definitions, array_flip($have)) as $key => [$name, $valueType, $units]) {
                $items[] = ['hostid' => $ids[$host], 'name' => $name, 'key_' => $key, 'type' => 2, 'value_type' => $valueType, 'units' => $units];
            }
        }
        if ($items !== []) {
            $call('item.create', $items);
        }

        $clock = now()->getTimestamp();
        $values = [];
        foreach ($hosts as $host => [, $current]) {
            foreach ($current as $key => $value) {
                $values[] = ['host' => $host, 'key' => $key, 'value' => $value, 'clock' => $clock];
            }
        }
        $call('history.push', $values);
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private static function grafana(array $config): void
    {
        $base = self::base($config);
        $http = IntegrationTypes::http($config['token'] ?? null, $base);

        // Data source: the Prometheus server set on the card, else the CP /metrics with the Prometheus integration token.
        $prometheus = Integration::ofType('prometheus');
        $scrape = (string) ($prometheus?->config['token'] ?? '');
        $source = ['name' => 'MagicDNS', 'uid' => self::GRAFANA_UID, 'type' => 'prometheus', 'access' => 'proxy',
            'url' => ($config['prometheus_url'] ?? '') !== '' ? (string) $config['prometheus_url'] : rtrim((string) config('app.url'), '/'),
            ...(($config['prometheus_url'] ?? '') === '' && $scrape !== '' ? ['jsonData' => ['httpHeaderName1' => 'Authorization'], 'secureJsonData' => ['httpHeaderValue1' => 'Bearer '.$scrape]] : [])];
        $put = $http->put("{$base}/api/datasources/uid/".self::GRAFANA_UID, $source);
        ($put->status() === 404 ? $http->post("{$base}/api/datasources", $source) : $put)->throw();

        $folderUid = null;
        if (($config['folder'] ?? '') !== '') {
            $folderUid = $http->get("{$base}/api/folders", ['limit' => 1000])->throw()->collect()->firstWhere('title', $config['folder'])['uid']
                ?? $http->post("{$base}/api/folders", ['title' => $config['folder']])->throw()->json('uid');
        }
        $dashboard = json_decode((string) file_get_contents(module_path('Telemetry', 'resources/grafana/magicdns-dashboard.json')), true);
        $http->post("{$base}/api/dashboards/db", ['dashboard' => $dashboard, 'overwrite' => true, 'message' => 'MagicDNS',
            ...($folderUid !== null ? ['folderUid' => $folderUid] : [])])->throw();
    }

    /**
     * @param  array<string, mixed>  $config
     */
    private static function base(array $config): string
    {
        return rtrim((string) $config['url'], '/');
    }

    /**
     * Zabbix technical host name: letters, digits, dots, dashes and underscores.
     */
    private static function host(string $kind, string $name): string
    {
        return 'magicdns-'.$kind.'-'.preg_replace('/[^A-Za-z0-9._-]/', '_', rtrim($name, '.'));
    }
}
