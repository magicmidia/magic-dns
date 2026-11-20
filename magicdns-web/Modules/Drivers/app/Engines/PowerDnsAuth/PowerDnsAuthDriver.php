<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\PowerDnsAuth;

use Illuminate\Http\Client\PendingRequest;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;

/**
 * PowerDNS Authoritative 4.9+ over its REST API (`/api/v1/servers/{server}`, X-API-Key) — docs/13 §3.
 * Zones are created `Native` with SOA-EDIT-API off, so the SOA serial on the server is always MagicDNS's.
 */
final readonly class PowerDnsAuthDriver implements AuthoritativeDriverInterface
{
    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'powerdns-auth';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(zones: true, dnssec: true, import_zones: true, health: true, cache_flush: true);
    }

    public function credentialFields(): array
    {
        return [
            DriverHttp::endpointField('http://pdns.example.internal:8081'),
            new CredentialField('api_key', 'password', 'driver.field.api_key', required: true, help: 'driver.field.api_key.help'),
            new CredentialField('server_id', 'text', 'driver.field.server_id', default: 'localhost', placeholder: 'localhost'),
            DriverHttp::insecureTlsField(),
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

        $ok = ($server['daemon_type'] ?? null) === 'authoritative';

        return new ConnectionTestResult(
            ok: $ok,
            version: $server['version'] ?? null,
            message: $ok ? __('Connected to PowerDNS Authoritative :version.', ['version' => (string) ($server['version'] ?? '?')])
                : __('The endpoint is not a PowerDNS Authoritative server.'),
            latency_ms: DriverHttp::elapsedMs($start),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $server = DriverHttp::send(fn () => $this->http()->get($this->server()))->json();
        $stats = self::statistics(DriverHttp::send(fn () => $this->http()->get($this->server('/statistics')))->json());

        return new NodeHealthDTO(
            online: true,
            version: $server['version'] ?? null,
            uptime_s: isset($stats['uptime']) ? (int) $stats['uptime'] : null,
            cache_entries: isset($stats['packetcache-size']) ? (int) $stats['packetcache-size'] + (int) ($stats['query-cache-size'] ?? 0) : null,
            details: array_intersect_key($stats, array_flip(['udp-queries', 'tcp-queries', 'servfail-packets', 'latency'])),
        );
    }

    /**
     * The auth API purges exact names only: null flushes the apex of every zone (zone edits through the API already
     * purge the zone's cache on the server).
     */
    public function flushCache(?string $domain = null): bool
    {
        $names = $domain !== null ? [$domain] : array_column($this->zones(), 'name');

        foreach ($names as $name) {
            DriverHttp::send(fn () => $this->http()->put($this->server('/cache/flush?').http_build_query(['domain' => $name])));
        }

        return true;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        $desired = RrsetMapper::desired($zone);
        $existing = DriverHttp::send(fn () => $this->http()->get($this->zonePath($zone->name)), allowMissing: true);

        if (DriverHttp::isMissing($existing)) {
            DriverHttp::send(fn () => $this->http()->post($this->server('/zones'), [
                'name' => $zone->name,
                'kind' => 'Native',
                'nameservers' => [],
                'soa_edit_api' => '',
                'rrsets' => array_map(fn (array $s): array => [
                    ...$s, 'records' => array_map(fn (string $c): array => ['content' => $c, 'disabled' => false], $s['records']),
                ], array_values($desired)),
            ]));

            return new SyncResult(ok: true, message: __('Zone created.'), serial: $zone->serial, changes: count($desired));
        }

        $current = $existing->json();
        if (($current['soa_edit_api'] ?? '') !== '') {
            // Otherwise PowerDNS rewrites the serial on every API change.
            DriverHttp::send(fn () => $this->http()->put($this->zonePath($zone->name), ['soa_edit_api' => '']));
        }

        $changes = RrsetMapper::diff(RrsetMapper::current($current['rrsets'] ?? []), $desired);
        if ($changes !== []) {
            DriverHttp::send(fn () => $this->http()->patch($this->zonePath($zone->name), ['rrsets' => $changes]));
        }

        return new SyncResult(ok: true, message: $changes === [] ? __('Already up to date.') : __('RRsets updated.'), serial: $zone->serial, changes: count($changes));
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        $response = DriverHttp::send(fn () => $this->http()->delete($this->zonePath($zoneName)), allowMissing: true);

        return new SyncResult(ok: true, message: DriverHttp::isMissing($response) ? __('Zone was already absent.') : __('Zone deleted.'), changes: DriverHttp::isMissing($response) ? 0 : 1);
    }

    public function pullZones(): array
    {
        return array_map(
            fn (array $z) => RrsetMapper::toImported(DriverHttp::send(fn () => $this->http()->get($this->zonePath($z['name'])))->json()),
            $this->zones(),
        );
    }

    /**
     * Keys are generated by PowerDNS (one active CSK when the zone has none); api-rectify keeps NSEC3/ordernames
     * right after later PATCHes. DS = SHA-256 digests of the active keys.
     */
    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        $path = $this->zonePath($zoneName);
        $keys = DriverHttp::send(fn () => $this->http()->get("{$path}/cryptokeys"))->json();
        $changes = 0;

        if (array_filter($keys, fn (array $k): bool => (bool) ($k['active'] ?? false)) === []) {
            DriverHttp::send(fn () => $this->http()->post("{$path}/cryptokeys", ['keytype' => 'csk', 'active' => true, 'algorithm' => 'ecdsap256sha256']));
            DriverHttp::send(fn () => $this->http()->put($path, ['api_rectify' => true]));
            DriverHttp::send(fn () => $this->http()->put("{$path}/rectify"));
            $keys = DriverHttp::send(fn () => $this->http()->get("{$path}/cryptokeys"))->json();
            $changes = 1;
        }

        $ds = [];
        foreach ($keys as $key) {
            foreach (($key['active'] ?? false) ? (array) ($key['ds'] ?? []) : [] as $digest) {
                if ((preg_split('/\s+/', (string) $digest)[2] ?? '') === '2') {
                    $ds[] = strtolower($zoneName).' IN DS '.$digest;
                }
            }
        }

        return new SyncResult(ok: true, message: __('DNSSEC enabled on the server.'), changes: $changes, details: ['ds' => $ds]);
    }

    private function http(): PendingRequest
    {
        return DriverHttp::client($this->connection, '/api/v1/servers', [
            'X-API-Key' => (string) $this->connection->credential('api_key', ''),
        ]);
    }

    /**
     * PowerDNS zone ids are the absolute name with `/` encoded as `=2F`.
     */
    private function zonePath(string $zoneName): string
    {
        return $this->server('/zones/'.rawurlencode(str_replace('/', '=2F', rtrim(strtolower($zoneName), '.').'.')));
    }

    /**
     * Server path (no trailing slash: PowerDNS answers 404 to /servers/localhost/).
     */
    private function server(string $suffix = ''): string
    {
        return '/'.rawurlencode((string) $this->connection->credential('server_id', 'localhost') ?: 'localhost').$suffix;
    }

    /**
     * @return list<array{name: string, kind: string}>
     */
    private function zones(): array
    {
        /** @var list<array{name: string, kind: string}> */
        return DriverHttp::send(fn () => $this->http()->get($this->server('/zones')))->json();
    }

    /**
     * @param  list<array{name: string, type: string, value: mixed}>  $items
     * @return array<string, string>
     */
    private static function statistics(array $items): array
    {
        $stats = [];
        foreach ($items as $item) {
            if ($item['type'] === 'StatisticItem') {
                $stats[$item['name']] = (string) $item['value'];
            }
        }

        return $stats;
    }
}
