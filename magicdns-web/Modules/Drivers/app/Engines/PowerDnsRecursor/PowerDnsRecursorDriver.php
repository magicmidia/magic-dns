<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\PowerDnsRecursor;

use Illuminate\Http\Client\PendingRequest;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\QueryLogPage;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Drivers\Support\RpzPlan;

/**
 * PowerDNS Recursor 5.x over its REST API (X-API-Key) — docs/13 §3. MagicDNS forward/stub zones become `Forwarded`
 * zones (forward: recursion desired; stub: not). Needs `api-config-dir` on the recursor so API zones persist.
 * RPZ (docs/16 C8): the REST API cannot configure it, so with `rpz_source_node` the driver only checks
 * `rpzstatistics` and warns with the `rpzPrimary(...)` line to add (`rpz_mode = managed`) or just reports the zone
 * missing (`existing_lua`, the operator's Lua loads it); `disabled` turns filtering off.
 */
final readonly class PowerDnsRecursorDriver implements FilteringDriverInterface, ForwardingDriverInterface
{
    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'powerdns-recursor';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        $rpz = $this->rpzSource() !== '' && $this->connection->credential('rpz_mode', 'managed') !== 'disabled';

        return new DriverCapabilitiesDTO(forward_zones: true, filtering_lists: $rpz, filtering_rules: $rpz, health: true, cache_flush: true);
    }

    public function credentialFields(): array
    {
        return [
            DriverHttp::endpointField('http://recursor.example.internal:8082'),
            new CredentialField('api_key', 'password', 'driver.field.api_key', required: true, help: 'driver.field.api_key.help'),
            new CredentialField('server_id', 'text', 'driver.field.server_id', default: 'localhost', placeholder: 'localhost'),
            DriverHttp::insecureTlsField(),
            new CredentialField('rpz_source_node', 'text', 'driver.field.rpz_source_node', help: 'driver.field.rpz_source_node.help', placeholder: '192.0.2.53'),
            new CredentialField('rpz_mode', 'select', 'driver.field.rpz_mode', help: 'driver.field.rpz_mode.help', options: [
                ['value' => 'managed', 'label' => 'driver.field.rpz_mode.managed'],
                ['value' => 'existing_lua', 'label' => 'driver.field.rpz_mode.existing_lua'],
                ['value' => 'disabled', 'label' => 'driver.field.rpz_mode.disabled'],
            ], default: 'managed'),
        ];
    }

    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $server = DriverHttp::send(fn () => $this->http()->get($this->server()))->json();
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        $ok = ($server['daemon_type'] ?? null) === 'recursor';

        return new ConnectionTestResult(
            ok: $ok,
            version: $server['version'] ?? null,
            message: $ok ? __('Connected to PowerDNS Recursor :version.', ['version' => (string) ($server['version'] ?? '?')])
                : __('The endpoint is not a PowerDNS Recursor.'),
            latency_ms: DriverHttp::elapsedMs($start),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $server = DriverHttp::send(fn () => $this->http()->get($this->server()))->json();
        $stats = [];
        foreach (DriverHttp::send(fn () => $this->http()->get($this->server('/statistics')))->json() as $item) {
            if (($item['type'] ?? '') === 'StatisticItem') {
                $stats[(string) $item['name']] = (string) $item['value'];
            }
        }

        return new NodeHealthDTO(
            online: true,
            version: $server['version'] ?? null,
            uptime_s: isset($stats['uptime']) ? (int) $stats['uptime'] : null,
            cache_entries: isset($stats['cache-entries']) ? (int) $stats['cache-entries'] : null,
            details: array_intersect_key($stats, array_flip(['questions', 'cache-hits', 'cache-misses', 'servfail-answers'])),
        );
    }

    public function flushCache(?string $domain = null): bool
    {
        DriverHttp::send(fn () => $this->http()->put($this->server('/cache/flush?').http_build_query(['domain' => $domain ?? '.', 'subtree' => 'true'])));

        return true;
    }

    public function pushForwardZone(ZoneDTO $zone): SyncResult
    {
        $body = [
            'name' => $zone->name,
            'kind' => 'Forwarded',
            'servers' => self::servers($zone->forwarders),
            'recursion_desired' => $zone->type === 'forward',
        ];
        $path = $this->server('/zones/'.rawurlencode($zone->name));
        $existing = DriverHttp::send(fn () => $this->http()->get($path), allowMissing: true);

        if (DriverHttp::isMissing($existing)) {
            DriverHttp::send(fn () => $this->http()->post($this->server('/zones'), $body));

            return new SyncResult(ok: true, message: __('Zone created.'), serial: $zone->serial, changes: 1);
        }

        $current = $existing->json();
        if (($current['kind'] ?? '') !== 'Forwarded') {
            throw new DriverException(__('Zone :zone exists on the recursor as :kind; remove it there first.', ['zone' => $zone->name, 'kind' => (string) ($current['kind'] ?? '?')]), retryable: false);
        }

        if (($current['servers'] ?? []) === $body['servers'] && (bool) ($current['recursion_desired'] ?? false) === $body['recursion_desired']) {
            return new SyncResult(ok: true, message: __('Already up to date.'), serial: $zone->serial);
        }

        DriverHttp::send(fn () => $this->http()->put($path, $body));

        return new SyncResult(ok: true, message: __('Zone updated.'), serial: $zone->serial, changes: 1);
    }

    public function deleteForwardZone(string $zoneName): SyncResult
    {
        $response = DriverHttp::send(fn () => $this->http()->delete($this->server('/zones/'.rawurlencode($zoneName))), allowMissing: true);

        return new SyncResult(ok: true, message: DriverHttp::isMissing($response) ? __('Zone was already absent.') : __('Zone deleted.'), changes: DriverHttp::isMissing($response) ? 0 : 1);
    }

    /** The blocklists travel inside the RPZ zone (served by magic-dnsd): nothing to push. */
    public function syncBlocklists(array $blocklistBundles): SyncResult
    {
        return SyncResult::applied(0);
    }

    /**
     * Checks that the recursor loaded the bundle's RPZ zone (`GET …/rpzstatistics`) and that its serial is the bundle
     * revision; never writes (the REST API has no RPZ configuration).
     */
    public function syncFilterPolicies(array $policies): SyncResult
    {
        $warnings = RpzPlan::warnings($policies['policies'], $policies['global_rules']);
        $rpz = $policies['rpz_export'] ?? null;
        if ($rpz === null) {
            return SyncResult::applied(0, [__('The filter bundle has no RPZ export yet (no RPZ consumer when it was compiled).')]);
        }

        $zone = rtrim($rpz['zone'], '.').'.';
        $stats = (array) DriverHttp::send(fn () => $this->http()->get($this->server('/rpzstatistics')))->json();
        $loaded = $stats[$zone] ?? $stats[rtrim($zone, '.')] ?? null;

        if (! is_array($loaded)) {
            $warnings[] = $this->connection->credential('rpz_mode', 'managed') === 'existing_lua'
                ? __('The recursor has not loaded the RPZ zone :zone (check its Lua configuration).', ['zone' => $zone])
                : __('The recursor has not loaded the RPZ zone; add to its Lua configuration: :line', ['line' => RpzPlan::recursorLua($rpz, $this->rpzSource())]);
        } elseif (isset($policies['revision'], $loaded['serial']) && (int) $loaded['serial'] !== (int) $policies['revision']) {
            $warnings[] = __('The recursor has RPZ serial :serial, the bundle is at :revision (waiting for NOTIFY/refresh).', ['serial' => (string) $loaded['serial'], 'revision' => (string) $policies['revision']]);
        }

        return SyncResult::applied(0, $warnings);
    }

    /** Safe Search rewrites are records of the RPZ zone. */
    public function syncCustomRewrites(array $rewrites): SyncResult
    {
        return SyncResult::applied(0);
    }

    /** The recursor has no query log API (capability `query_logs` off). */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage
    {
        return new QueryLogPage(cursor: $cursor);
    }

    /**
     * MagicDNS destinations (docs/09) → recursor `servers`. Only plain DNS (IP, IP:port, [IPv6]:port) exists there:
     * tcp://, tls:// and https:// destinations are refused instead of silently downgraded.
     *
     * @param  list<string>  $destinations
     * @return list<string>
     */
    public static function servers(array $destinations): array
    {
        return array_map(function (string $destination): string {
            if (str_contains($destination, '://')) {
                throw new DriverException(__('Destination :destination is not supported by PowerDNS Recursor (plain DNS only).', ['destination' => $destination]), retryable: false);
            }

            // Port 53 made explicit: the recursor reports servers as IP:port, so the up-to-date check compares equal.
            if (filter_var($destination, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                return "[{$destination}]:53";
            }

            return filter_var($destination, FILTER_VALIDATE_IP) !== false ? "{$destination}:53" : $destination;
        }, $destinations);
    }

    private function rpzSource(): string
    {
        return trim((string) $this->connection->credential('rpz_source_node', ''));
    }

    private function http(): PendingRequest
    {
        return DriverHttp::client($this->connection, '/api/v1/servers', [
            'X-API-Key' => (string) $this->connection->credential('api_key', ''),
        ]);
    }

    /**
     * Server path (no trailing slash: PowerDNS answers 404 to /servers/localhost/).
     */
    private function server(string $suffix = ''): string
    {
        return '/'.rawurlencode((string) $this->connection->credential('server_id', 'localhost') ?: 'localhost').$suffix;
    }
}
