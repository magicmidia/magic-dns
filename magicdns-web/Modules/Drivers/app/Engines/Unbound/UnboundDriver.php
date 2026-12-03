<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Unbound;

use Illuminate\Support\Facades\Cache;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Drivers\Support\LocalRecords;

/**
 * Unbound 1.17+ over `unbound-control` (remote-control TLS, docs/16 C32): forward/stub zones (`forward_add`,
 * `stub_add`), A/AAAA/CNAME of linked zones as local data in a transparent local zone (like AdGuard rewrites,
 * docs/13 §6), cache flush and `status`/`stats_noreset`. Control-channel changes live in memory: an Unbound restart
 * drops them until the next sync of the zone (docs/13).
 */
final readonly class UnboundDriver implements AuthoritativeDriverInterface, ForwardingDriverInterface
{
    private const array LOCAL_TYPES = ['A', 'AAAA', 'CNAME'];

    public function __construct(private DriverConnection $connection, private UnboundControl $control) {}

    public function key(): string
    {
        return 'unbound';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(forward_zones: true, rewrites: true, health: true, cache_flush: true);
    }

    public function credentialFields(): array
    {
        return [
            new CredentialField('endpoint', 'text', 'driver.field.unbound_endpoint', required: true, help: 'driver.field.unbound_endpoint.help', placeholder: '192.0.2.10:8953'),
            new CredentialField('server_cert', 'textarea', 'driver.field.unbound_server_cert', required: true, help: 'driver.field.unbound_server_cert.help', placeholder: '-----BEGIN CERTIFICATE-----'),
            new CredentialField('control_cert', 'textarea', 'driver.field.unbound_control_cert', required: true, help: 'driver.field.unbound_control_cert.help', placeholder: '-----BEGIN CERTIFICATE-----'),
            new CredentialField('control_key', 'textarea', 'driver.field.unbound_control_key', required: true, help: 'driver.field.unbound_control_key.help', placeholder: '-----BEGIN PRIVATE KEY-----'),
        ];
    }

    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $status = $this->status();
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        return new ConnectionTestResult(ok: true, version: $status['version'] ?? null, message: __('Connected.'), latency_ms: DriverHttp::elapsedMs($start));
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $status = $this->status();
        $stats = self::keyValues($this->run('stats_noreset'), '=');
        $queries = (int) ($stats['total.num.queries'] ?? 0);
        $now = time();

        // QPS = query counter delta since the previous poll, like the BIND9 driver.
        $cacheKey = 'drivers:unbound:queries:'.($this->connection->nodeId ?? $this->connection->endpoint);
        /** @var array{0: int, 1: int}|null $previous */
        $previous = Cache::get($cacheKey);
        Cache::put($cacheKey, [$now, $queries], 600);
        $qps = $previous !== null && $now > $previous[0] && $queries >= $previous[1] ? round(($queries - $previous[1]) / ($now - $previous[0]), 2) : null;

        // Uptime went down = Unbound restarted and dropped what the control channel had set (PollDriverHealthJob resyncs).
        $uptime = isset($status['uptime']) ? (int) $status['uptime'] : null;
        $uptimeKey = 'drivers:unbound:uptime:'.($this->connection->nodeId ?? $this->connection->endpoint);
        $lastUptime = Cache::get($uptimeKey);
        if ($uptime !== null) {
            Cache::put($uptimeKey, $uptime, 86400);
        }

        return new NodeHealthDTO(
            online: true,
            version: $status['version'] ?? null,
            uptime_s: $uptime,
            qps: $qps,
            details: ['queries' => $queries, 'cache_hits' => (int) ($stats['total.num.cachehits'] ?? 0), 'cache_misses' => (int) ($stats['total.num.cachemiss'] ?? 0),
                'restarted' => $uptime !== null && is_int($lastUptime) && $uptime < $lastUptime],
        );
    }

    public function flushCache(?string $domain = null): bool
    {
        $this->run($domain === null ? 'flush_zone .' : 'flush '.self::fqdn($domain));

        return true;
    }

    /**
     * Converges the local data inside the zone (owned by name, docs/13 §6) to its A/AAAA/CNAME records. A name with
     * any difference is rewritten whole (`local_data_remove` drops every type of that name).
     */
    public function pushZone(ZoneDTO $zone): SyncResult
    {
        $local = LocalRecords::fromZone($zone, 'Unbound', wildcards: false);
        $apex = $local->apex;
        $desired = [];
        foreach ($local->entries as $e) {
            $desired[$e['name']][] = sprintf('%s. %d IN %s %s', $e['name'], $e['ttl'], $e['type'], $e['type'] === 'CNAME' ? $e['content'].'.' : $e['content']);
        }
        $current = $this->localData($local);

        $changes = 0;
        if (! in_array($apex, $this->localZones(), true)) {
            $this->run("local_zone {$apex}. transparent");
            $changes++;
        }
        foreach (array_unique([...array_keys($desired), ...array_keys($current)]) as $name) {
            if (self::sameRecords($desired[$name] ?? [], $current[$name] ?? [])) {
                continue;
            }
            $this->run("local_data_remove {$name}.");
            foreach ($desired[$name] ?? [] as $rr) {
                $this->run('local_data '.$rr);
            }
            $changes++;
        }

        return new SyncResult(ok: true, message: $changes === 0 ? __('Already up to date.') : __(':count changes applied.', ['count' => (string) $changes]),
            serial: $zone->serial, changes: $changes, details: $local->warnings === [] ? [] : ['warnings' => $local->warnings]);
    }

    /** Removes the zone's local data; the (transparent, now empty) local zone stays: it may predate MagicDNS. */
    public function deleteZone(string $zoneName): SyncResult
    {
        $names = array_keys($this->localData(LocalRecords::owner($zoneName)));
        foreach ($names as $name) {
            $this->run("local_data_remove {$name}.");
        }

        return new SyncResult(ok: true, message: $names === [] ? __('Zone was already absent.') : __('Zone deleted.'), changes: count($names));
    }

    public function pullZones(): array
    {
        return [];
    }

    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        return new SyncResult(ok: false, message: __('DNSSEC is not supported by the Unbound driver.'));
    }

    /** `forward` → `forward_add` (recursion desired), `stub` → `stub_add`; the other kind is removed first. */
    public function pushForwardZone(ZoneDTO $zone): SyncResult
    {
        $name = self::fqdn($zone->name);
        $kind = $zone->type === 'stub' ? 'stub' : 'forward';
        $servers = self::servers($zone->forwarders);
        $existing = $this->forwards();

        if (($existing[$name]['kind'] ?? null) === $kind && $existing[$name]['servers'] === $servers) {
            return new SyncResult(ok: true, message: __('Already up to date.'), serial: $zone->serial);
        }
        if (isset($existing[$name])) {
            $this->run($existing[$name]['kind'].'_remove '.$name);
        }
        $this->run("{$kind}_add {$name} ".implode(' ', $servers));

        return new SyncResult(ok: true, message: isset($existing[$name]) ? __('Zone updated.') : __('Zone created.'), serial: $zone->serial, changes: 1);
    }

    public function deleteForwardZone(string $zoneName): SyncResult
    {
        $name = self::fqdn($zoneName);
        $existing = $this->forwards()[$name] ?? null;
        if ($existing === null) {
            return new SyncResult(ok: true, message: __('Zone was already absent.'));
        }
        $this->run($existing['kind'].'_remove '.$name);

        return new SyncResult(ok: true, message: __('Zone deleted.'), changes: 1);
    }

    /**
     * Destinations as `unbound-control` addresses (`IP` or `IP@port`). Only plain DNS to IPs.
     *
     * @param  list<string>  $destinations
     * @return list<string>
     */
    public static function servers(array $destinations): array
    {
        return array_map(function (string $destination): string {
            [$ip, $port] = match (true) {
                preg_match('/^\[([^\]]+)\]:(\d+)$/', $destination, $m) === 1 => [$m[1], $m[2]],
                substr_count($destination, ':') === 1 => explode(':', $destination, 2),
                default => [$destination, '53'],
            };
            if (filter_var($ip, FILTER_VALIDATE_IP) === false || ! ctype_digit($port)) {
                throw new DriverException(__('Destination :destination is not supported by Unbound (plain DNS to an IP only).', ['destination' => $destination]), retryable: false);
            }

            return $port === '53' ? $ip : "{$ip}@{$port}";
        }, $destinations);
    }

    /**
     * `list_forwards` + `list_stubs` lines (`name IN forward [+flags] addr…`).
     *
     * @return array<string, array{kind: string, servers: list<string>}>
     */
    private function forwards(): array
    {
        $zones = [];
        foreach (['forward' => 'list_forwards', 'stub' => 'list_stubs'] as $kind => $command) {
            foreach (self::lines($this->run($command)) as $line) {
                $parts = preg_split('/\s+/', $line) ?: [];
                if (count($parts) < 3 || strtoupper($parts[1]) !== 'IN') {
                    continue;
                }
                $servers = array_values(array_filter(array_slice($parts, 3), fn (string $p): bool => ! str_starts_with($p, '+')));
                $zones[strtolower($parts[0])] = ['kind' => $kind, 'servers' => $servers];
            }
        }

        return $zones;
    }

    /**
     * A/AAAA/CNAME local data owned by $owner, grouped by name (no trailing dot), as `name. ttl IN TYPE rdata`.
     *
     * @return array<string, list<string>>
     */
    private function localData(LocalRecords $owner): array
    {
        $data = [];
        foreach (self::lines($this->run('list_local_data')) as $line) {
            $parts = preg_split('/\s+/', $line, 5) ?: [];
            if (count($parts) < 5 || ! in_array(strtoupper($parts[3]), self::LOCAL_TYPES, true) || ! $owner->owns($parts[0])) {
                continue;
            }
            $name = LocalRecords::name($parts[0]);
            $type = strtoupper($parts[3]);
            $data[$name][] = sprintf('%s. %d IN %s %s', $name, (int) $parts[1], $type, $type === 'CNAME' ? LocalRecords::name($parts[4]).'.' : strtolower($parts[4]));
        }

        return $data;
    }

    /**
     * @return list<string> names without trailing dot
     */
    private function localZones(): array
    {
        return array_map(fn (string $line): string => LocalRecords::name((string) strtok($line, " \t")), self::lines($this->run('list_local_zones')));
    }

    /**
     * @param  list<string>  $a
     * @param  list<string>  $b
     */
    private static function sameRecords(array $a, array $b): bool
    {
        sort($a);
        sort($b);

        return $a === $b;
    }

    /**
     * @return array<string, string>
     */
    private function status(): array
    {
        $status = self::keyValues($this->run('status'), ':');
        if (isset($status['uptime'])) {
            $status['uptime'] = (string) (int) $status['uptime'];
        }

        return $status;
    }

    /**
     * @return array<string, string>
     */
    private static function keyValues(string $output, string $separator): array
    {
        $values = [];
        foreach (self::lines($output) as $line) {
            if (str_contains($line, $separator)) {
                [$key, $value] = explode($separator, $line, 2);
                $values[trim($key)] = trim($value);
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private static function lines(string $output): array
    {
        return array_values(array_filter(array_map(trim(...), explode("\n", $output)), fn (string $l): bool => $l !== ''));
    }

    private static function fqdn(string $name): string
    {
        return LocalRecords::name($name).'.';
    }

    private function run(string $command): string
    {
        return $this->control->run($this->connection, $command);
    }
}
