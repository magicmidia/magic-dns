<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Cache;
use Illuminate\Validation\ValidationException;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\QueryLogPage;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PowerDnsAuth\RrsetMapper;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Drivers\Support\RpzPlan;
use Modules\Zones\Contracts\ZoneTransferPeers;

/**
 * BIND 9.18+ (docs/13 §3): statistics channel JSON (endpoint) for version/uptime/QPS/zone list, RNDC (native protocol,
 * HMAC-SHA256) for status/reconfig/reload/flush/refresh/retransfer, DNS with TSIG for AXFR and RFC 2136 UPDATE, and an
 * SSH agent that edits only the MagicDNS include file (one line per zone) and writes zone files.
 * `bind_mode`: `dynamic` (BIND is primary, MagicDNS sends RRset diffs) or `secondary` (hidden master: BIND pulls the
 * zone from `source_node`, a magic-dnsd node; the zone's transfer settings get BIND's address and the node's TSIG key).
 * With `rpz_source_node` (docs/16 C8) BIND also filters: a secondary RPZ zone pulled from that magic-dnsd node, used
 * by the operator's `response-policy` (the driver never edits `options`; a missing statement is a sync warning).
 */
final readonly class Bind9Driver implements AuthoritativeDriverInterface, FilteringDriverInterface
{
    public const string DYNAMIC = 'dynamic';

    public const string SECONDARY = 'secondary';

    public function __construct(private DriverConnection $connection, private ZoneTransferPeers $transfers) {}

    public function key(): string
    {
        return 'bind9';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        $rpz = $this->rpzSource() !== '';

        return new DriverCapabilitiesDTO(zones: true, import_zones: true, filtering_lists: $rpz, filtering_rules: $rpz, health: true, cache_flush: true);
    }

    public function credentialFields(): array
    {
        return [
            new CredentialField('endpoint', 'url', 'driver.field.bind_stats_endpoint', required: true, help: 'driver.field.bind_stats_endpoint.help', placeholder: 'http://bind.example.internal:8053'),
            new CredentialField('bind_mode', 'select', 'driver.field.bind_mode', required: true, help: 'driver.field.bind_mode.help', options: [
                ['value' => self::DYNAMIC, 'label' => 'driver.field.bind_mode.dynamic'],
                ['value' => self::SECONDARY, 'label' => 'driver.field.bind_mode.secondary'],
            ], default: self::DYNAMIC),
            new CredentialField('source_node', 'text', 'driver.field.source_node', help: 'driver.field.source_node.help', placeholder: '192.0.2.53'),
            new CredentialField('bind_address', 'text', 'driver.field.bind_address', help: 'driver.field.bind_address.help', placeholder: '192.0.2.10'),
            new CredentialField('dns_port', 'number', 'driver.field.dns_port', default: 53),
            new CredentialField('tsig_name', 'text', 'driver.field.tsig_name', required: true, help: 'driver.field.tsig_name.help', default: 'magicdns'),
            new CredentialField('tsig_algorithm', 'select', 'driver.field.tsig_algorithm', required: true, options: [
                ['value' => 'hmac-sha256', 'label' => 'hmac-sha256'],
                ['value' => 'hmac-sha512', 'label' => 'hmac-sha512'],
            ], default: 'hmac-sha256'),
            new CredentialField('tsig_secret', 'password', 'driver.field.tsig_secret', required: true, help: 'driver.field.tsig_secret.help'),
            new CredentialField('rndc_port', 'number', 'driver.field.rndc_port', default: 953),
            new CredentialField('rndc_secret', 'password', 'driver.field.rndc_secret', required: true, help: 'driver.field.rndc_secret.help'),
            new CredentialField('ssh_port', 'number', 'driver.field.ssh_port', default: 22),
            new CredentialField('ssh_user', 'text', 'driver.field.ssh_user', help: 'driver.field.ssh_user.help'),
            new CredentialField('ssh_private_key', 'textarea', 'driver.field.ssh_private_key', help: 'driver.field.ssh_private_key.help'),
            new CredentialField('ssh_host_key', 'text', 'driver.field.ssh_host_key', help: 'driver.field.ssh_host_key.help', placeholder: 'ssh-ed25519 AAAA…'),
            new CredentialField('zones_conf', 'text', 'driver.field.zones_conf', help: 'driver.field.zones_conf.help', default: '/etc/bind/magicdns-zones.conf'),
            new CredentialField('zone_dir', 'text', 'driver.field.zone_dir', help: 'driver.field.zone_dir.help', default: '/var/lib/bind'),
            new CredentialField('rpz_source_node', 'text', 'driver.field.rpz_source_node', help: 'driver.field.rpz_source_node.help', placeholder: '192.0.2.53'),
        ];
    }

    /**
     * Statistics channel + RNDC (key check); SSH too for managed nodes (it is what creates and removes zones).
     */
    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $version = (string) ($this->stats('/server')['version'] ?? '');
            $this->rndc()->command('status');
            if ($this->connection->syncMode === DriverConnection::MANAGED) {
                $this->ssh()->run('true');
            }
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        $ok = $version !== '';

        return new ConnectionTestResult(
            ok: $ok,
            version: $ok ? $version : null,
            message: $ok ? __('Connected to BIND :version.', ['version' => $version]) : __('The endpoint is not a BIND statistics channel.'),
            latency_ms: DriverHttp::elapsedMs($start),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $server = $this->stats('/server');
        $queries = (int) ($server['opcodes']['QUERY'] ?? 0);
        $now = strtotime((string) ($server['current-time'] ?? '')) ?: time();
        $boot = strtotime((string) ($server['boot-time'] ?? ''));

        // QPS = query counter delta since the previous poll (PollDriverHealthJob runs every 30 s).
        $cacheKey = 'drivers:bind9:queries:'.($this->connection->nodeId ?? $this->connection->endpoint);
        /** @var array{0: int, 1: int}|null $previous */
        $previous = Cache::get($cacheKey);
        Cache::put($cacheKey, [$now, $queries], 600);
        $qps = $previous !== null && $now > $previous[0] && $queries >= $previous[1] ? round(($queries - $previous[1]) / ($now - $previous[0]), 2) : null;

        return new NodeHealthDTO(
            online: true,
            version: isset($server['version']) ? (string) $server['version'] : null,
            uptime_s: $boot !== false ? max(0, $now - $boot) : null,
            qps: $qps,
            details: ['queries' => $queries, 'updates' => (int) ($server['opcodes']['UPDATE'] ?? 0), 'zones' => count($this->zones())],
        );
    }

    public function flushCache(?string $domain = null): bool
    {
        $this->rndc()->command($domain === null ? 'flush' : 'flushname '.ZonesConf::zoneName($domain));

        return true;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        return $this->mode() === self::SECONDARY ? $this->pushSecondary($zone) : $this->pushDynamic($zone);
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        $name = ZonesConf::zoneName($zoneName);
        if ($this->mode() === self::SECONDARY) {
            $this->transfers->revoke($zoneName, $this->peerAddress());
        }

        $ssh = $this->ssh();
        $path = $this->confPath();
        $old = $ssh->read($path) ?? '';
        if (! ZonesConf::has($old, $name)) {
            return new SyncResult(ok: true, message: __('Zone was already absent.'), changes: 0);
        }

        $this->applyConf($ssh, $old, ZonesConf::remove($old, $name));
        $file = $this->zoneFile($name);
        $ssh->delete($file);
        $ssh->delete($file.'.jnl');

        return new SyncResult(ok: true, message: __('Zone deleted.'), changes: 1);
    }

    /**
     * Zone list from the statistics channel + AXFR (TSIG) of each. A zone that refuses the transfer comes back empty
     * with a warning instead of aborting the import.
     */
    public function pullZones(): array
    {
        $imported = [];
        foreach ($this->zones() as $name => $zone) {
            $secondary = in_array($zone['type'], ['secondary', 'slave'], true);

            try {
                $imported[] = ZoneDiff::toImported($name, $this->dns()->axfr($name), $secondary);
            } catch (DriverException $e) {
                $imported[] = new ImportedZoneDTO(name: $name, type: 'native', serial: $zone['serial'], warnings: [$e->getMessage()]);
            }
        }

        return $imported;
    }

    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        return new SyncResult(ok: false, message: __('DNSSEC is not supported by the BIND9 driver.'));
    }

    /** The blocklists travel inside the RPZ zone (served by magic-dnsd): nothing to push. */
    public function syncBlocklists(array $blocklistBundles): SyncResult
    {
        return SyncResult::applied(0);
    }

    /**
     * RPZ zone of the bundle as a secondary of `rpz_source_node` (key line + zone line in the managed include), then:
     * `response-policy` checked with `named-checkconf -p` (missing = warning with the statement to add) and
     * `rndc retransfer` when BIND's serial differs from the bundle revision.
     */
    public function syncFilterPolicies(array $policies): SyncResult
    {
        $warnings = RpzPlan::warnings($policies['policies'], $policies['global_rules']);
        $rpz = $policies['rpz_export'] ?? null;
        if ($rpz === null) {
            return SyncResult::applied(0, [__('The filter bundle has no RPZ export yet (no RPZ consumer when it was compiled).')]);
        }

        [$primary, $port] = self::hostPort($this->rpzSource(), 53);
        if (filter_var($primary, FILTER_VALIDATE_IP) === false) {
            throw new DriverException(__('RPZ needs the address of the source magic-dnsd node (IP or IP:port).'), retryable: false);
        }

        $zone = ZonesConf::zoneName($rpz['zone']);
        $key = rtrim($rpz['tsig']['name'], '.');
        $ssh = $this->ssh();
        $old = $ssh->read($this->confPath()) ?? '';
        $new = ZonesConf::putKey($old, $key, ZonesConf::keyBlock($key, $rpz['tsig']['algorithm'], $rpz['tsig']['secret']));
        $new = ZonesConf::put($new, $zone, ZonesConf::block($zone, $this->zoneFile($zone), $key, ['primaries' => $primary, 'port' => $port]));

        $changes = 0;
        if ($new !== $old) {
            $this->applyConf($ssh, $old, $new);
            $changes++;
        }

        [, $config] = $ssh->run('named-checkconf -p');
        if (! RpzPlan::bindCitesZone($config, $zone)) {
            $warnings[] = __('BIND does not use the RPZ zone yet; add to options: :statement', ['statement' => 'response-policy { zone "'.$zone.'"; };']);
        }

        $serial = $this->zones()[$zone.'.']['serial'] ?? null;
        if ($changes === 0 && $serial !== null && isset($policies['revision']) && $serial !== (int) $policies['revision']) {
            $this->rndc()->command('retransfer '.$zone);
            $changes++;
        }

        return SyncResult::applied($changes, $warnings);
    }

    /** Safe Search rewrites are records of the RPZ zone. */
    public function syncCustomRewrites(array $rewrites): SyncResult
    {
        return SyncResult::applied(0);
    }

    /** BIND has no query log API (capability `query_logs` off). */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage
    {
        return new QueryLogPage(cursor: $cursor);
    }

    /**
     * New zone: zone file with the whole zone + include line (checked, then `rndc reconfig`). Existing zone: AXFR,
     * RRset diff and one signed UPDATE with only what changed (SOA carries the MagicDNS serial).
     */
    private function pushDynamic(ZoneDTO $zone): SyncResult
    {
        $name = ZonesConf::zoneName($zone->name);

        if (! array_key_exists($name.'.', $this->zones())) {
            $file = $this->zoneFile($name);
            $this->provision($name, ZonesConf::block($name, $file, $this->tsigName()), $file, ZoneDiff::zoneFile($zone));

            return new SyncResult(ok: true, message: __('Zone created.'), serial: $zone->serial, changes: count(RrsetMapper::desired($zone)));
        }

        $plan = ZoneDiff::plan($zone, $this->dns()->axfr($name));
        $this->dns()->update($name, $plan['ops']);

        return new SyncResult(ok: true, message: $plan['changes'] === 0 ? __('Already up to date.') : __('RRsets updated.'), serial: $zone->serial, changes: $plan['changes']);
    }

    /**
     * Hidden master: the zone transfers to BIND's address with the node's TSIG key (Zones contract → new revision
     * when it changes), BIND gets a secondary zone pointing at `source_node`, and is asked to refresh — or to
     * retransfer when its serial is ahead of MagicDNS (zone recreated with a lower serial).
     */
    private function pushSecondary(ZoneDTO $zone): SyncResult
    {
        $name = ZonesConf::zoneName($zone->name);
        [$primary, $port] = self::hostPort((string) $this->connection->credential('source_node', ''), 53);
        if (filter_var($primary, FILTER_VALIDATE_IP) === false) {
            throw new DriverException(__('Secondary mode needs the address of the source magic-dnsd node (IP or IP:port).'), retryable: false);
        }

        try {
            $granted = $this->transfers->grant($zone->name, $this->peerAddress(), $this->tsigName(), $this->tsigAlgorithm(), (string) $this->connection->credential('tsig_secret', ''));
        } catch (ValidationException $e) {
            throw new DriverException((string) collect($e->errors())->flatten()->first(), retryable: false);
        }

        $current = $this->zones()[$name.'.'] ?? null;
        if ($current === null || ! in_array($current['type'], ['secondary', 'slave'], true)) {
            $this->provision($name, ZonesConf::block($name, $this->zoneFile($name), $this->tsigName(), ['primaries' => $primary, 'port' => $port]));

            return new SyncResult(ok: true, message: __('Secondary zone created; BIND transfers it from the source node.'), serial: $zone->serial, changes: 1);
        }

        $this->rndc()->command(($current['serial'] > $zone->serial ? 'retransfer ' : 'refresh ').$name);

        return new SyncResult(ok: true, message: __('Transfer requested.'), serial: $zone->serial, changes: $granted || $current['serial'] !== $zone->serial ? 1 : 0);
    }

    /**
     * Writes the zone file (checked with named-checkzone) and the include line, then `rndc reconfig` — or `reload`
     * of the zone when the line was already there.
     */
    private function provision(string $name, string $block, ?string $file = null, ?string $zoneFile = null): void
    {
        $ssh = $this->ssh();
        $path = $this->confPath();
        $old = $ssh->read($path) ?? '';
        $new = ZonesConf::put($old, $name, $block);

        if ($file !== null && $zoneFile !== null) {
            $ssh->write($file, $zoneFile);
            [$status, $output] = $ssh->run('named-checkzone -i none '.escapeshellarg($name).' '.escapeshellarg($file));
            if ($status !== 0) {
                $ssh->delete($file);

                throw new DriverException(__('named-checkzone refused the zone: :error', ['error' => $output]), retryable: false);
            }
        }

        if ($new === $old) {
            $this->rndc()->command('reload '.$name);

            return;
        }

        try {
            $this->applyConf($ssh, $old, $new);
        } catch (DriverException $e) {
            if ($file !== null && $zoneFile !== null) {
                $ssh->delete($file);
            }

            throw $e;
        }
    }

    /**
     * New include content → named-checkconf → `rndc reconfig`; a refused check or a failed reconfig restores the
     * previous content.
     */
    private function applyConf(BindSsh $ssh, string $old, string $new): void
    {
        $path = $this->confPath();
        $ssh->write($path, $new);
        [$status, $output] = $ssh->run('named-checkconf');
        if ($status !== 0) {
            $ssh->write($path, $old);

            throw new DriverException(__('named-checkconf refused the change (rolled back): :error', ['error' => $output]), retryable: false);
        }

        try {
            $this->rndc()->command('reconfig');
        } catch (DriverException $e) {
            // BIND did not load the change: put the include back so the retry starts from the same state.
            $ssh->write($path, $old);

            throw $e;
        }
    }

    /**
     * Authoritative IN zones of every view (statistics channel), keyed by absolute name.
     *
     * @return array<string, array{type: string, serial: int}>
     */
    private function zones(): array
    {
        $zones = [];
        foreach ((array) ($this->stats('/zones')['views'] ?? []) as $view => $data) {
            foreach ($view === '_bind' ? [] : (array) ($data['zones'] ?? []) as $zone) {
                $type = (string) ($zone['type'] ?? '');
                if (($zone['class'] ?? 'IN') === 'IN' && in_array($type, ['primary', 'master', 'secondary', 'slave'], true)) {
                    $zones[strtolower(rtrim((string) $zone['name'], '.')).'.'] = ['type' => $type, 'serial' => (int) ($zone['serial'] ?? 0)];
                }
            }
        }

        return $zones;
    }

    /**
     * @return array<string, mixed>
     */
    private function stats(string $path): array
    {
        $json = DriverHttp::send(fn () => $this->http()->get($path))->json();

        return is_array($json) ? $json : [];
    }

    private function http(): PendingRequest
    {
        return DriverHttp::client($this->connection, '/json/v1');
    }

    private function rndc(): Rndc
    {
        return new Rndc($this->host(), (int) $this->connection->credential('rndc_port', 953), $this->secret('rndc_secret'));
    }

    private function dns(): BindDns
    {
        return new BindDns($this->host(), (int) $this->connection->credential('dns_port', 53), new Tsig($this->tsigName(), $this->secret('tsig_secret'), $this->tsigAlgorithm()));
    }

    private function ssh(): BindSsh
    {
        return new BindSsh(
            $this->host(),
            (int) $this->connection->credential('ssh_port', 22),
            (string) $this->connection->credential('ssh_user', ''),
            (string) $this->connection->credential('ssh_private_key', ''),
            (string) $this->connection->credential('ssh_host_key', ''),
        );
    }

    private function rpzSource(): string
    {
        return trim((string) $this->connection->credential('rpz_source_node', ''));
    }

    private function mode(): string
    {
        return $this->connection->credential('bind_mode', self::DYNAMIC) === self::SECONDARY ? self::SECONDARY : self::DYNAMIC;
    }

    /**
     * BIND's address as the magic-dnsd node sees it (transfer ACL + NOTIFY target): `bind_address`, else the endpoint host.
     */
    private function peerAddress(): string
    {
        $address = trim((string) $this->connection->credential('bind_address', ''));

        return $address !== '' ? $address : $this->host();
    }

    /**
     * Endpoint host (DNS, RNDC and SSH live on the same server as the statistics channel), resolved to an IP and
     * checked by the SSRF guard (no link-local/metadata address).
     */
    private function host(): string
    {
        $host = strtolower(trim((string) parse_url((string) $this->connection->endpoint, PHP_URL_HOST), '[]'));
        if ($host === '') {
            throw new DriverException(__('The node has no endpoint.'), retryable: false);
        }

        return DriverHttp::safeHost($host);
    }

    private function tsigName(): string
    {
        return rtrim((string) $this->connection->credential('tsig_name', 'magicdns'), '.');
    }

    private function tsigAlgorithm(): string
    {
        return $this->connection->credential('tsig_algorithm') === 'hmac-sha512' ? 'hmac-sha512' : 'hmac-sha256';
    }

    private function secret(string $field): string
    {
        $raw = base64_decode(trim((string) $this->connection->credential($field, '')), true);
        if ($raw === false || $raw === '') {
            throw new DriverException(__('The :field credential must be the base64 secret of the key.', ['field' => $field]), retryable: false);
        }

        return $raw;
    }

    private function confPath(): string
    {
        return (string) ($this->connection->credential('zones_conf') ?: '/etc/bind/magicdns-zones.conf');
    }

    private function zoneFile(string $name): string
    {
        return rtrim((string) ($this->connection->credential('zone_dir') ?: '/var/lib/bind'), '/').'/'.$name.'.db';
    }

    /**
     * `IP`, `IP:port` or `[IPv6]:port`.
     *
     * @return array{0: string, 1: int}
     */
    private static function hostPort(string $value, int $defaultPort): array
    {
        $value = trim($value);

        return match (true) {
            preg_match('/^\[([^\]]+)\](?::(\d+))?$/', $value, $m) === 1 => [$m[1], ($m[2] ?? '') !== '' ? (int) $m[2] : $defaultPort],
            substr_count($value, ':') === 1 => [explode(':', $value)[0], (int) explode(':', $value)[1]],
            default => [$value, $defaultPort],
        };
    }
}
