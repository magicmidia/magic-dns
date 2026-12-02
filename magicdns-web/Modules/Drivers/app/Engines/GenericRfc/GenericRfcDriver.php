<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\GenericRfc;

use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\CredentialField;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\Bind9\BindDns;
use Modules\Drivers\Engines\Bind9\Tsig;
use Modules\Drivers\Engines\Bind9\ZoneDiff;
use Modules\Drivers\Support\DriverConnection;
use Modules\Drivers\Support\DriverException;
use Modules\Drivers\Support\DriverHttp;
use Modules\Drivers\Support\LocalRecords;

/**
 * Any primary that speaks the standards (docs/16 C32): AXFR with TSIG to read, RFC 2136 UPDATE with TSIG to write
 * (the same RRset diff as BIND9 dynamic mode). No API, so the zones must already exist on the server (an UPDATE
 * cannot create or delete a zone) and the import reads only the zones listed in `zones`. The server's own NOTIFY
 * tells its secondaries about each UPDATE.
 */
final readonly class GenericRfcDriver implements AuthoritativeDriverInterface
{
    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'generic-rfc';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(zones: true, import_zones: true);
    }

    public function credentialFields(): array
    {
        return [
            new CredentialField('endpoint', 'text', 'driver.field.rfc_endpoint', required: true, help: 'driver.field.rfc_endpoint.help', placeholder: '192.0.2.10:53'),
            new CredentialField('tsig_name', 'text', 'driver.field.tsig_name', required: true, help: 'driver.field.tsig_name.help', default: 'magicdns'),
            new CredentialField('tsig_algorithm', 'select', 'driver.field.tsig_algorithm', required: true, options: [
                ['value' => 'hmac-sha256', 'label' => 'hmac-sha256'],
                ['value' => 'hmac-sha512', 'label' => 'hmac-sha512'],
            ], default: 'hmac-sha256'),
            new CredentialField('tsig_secret', 'password', 'driver.field.tsig_secret', required: true, help: 'driver.field.tsig_secret.help'),
            new CredentialField('zones', 'textarea', 'driver.field.rfc_zones', help: 'driver.field.rfc_zones.help', placeholder: "example.com\n2.0.192.in-addr.arpa"),
        ];
    }

    /** AXFR of the first listed zone (checks TSIG too); without zones, only that the port answers TCP. */
    public function testConnection(): ConnectionTestResult
    {
        $start = hrtime(true);

        try {
            $zone = $this->zones()[0] ?? null;
            $zone === null ? $this->reach() : $this->dns()->axfr($zone);
        } catch (DriverException $e) {
            return new ConnectionTestResult(ok: false, version: null, message: $e->getMessage(), latency_ms: DriverHttp::elapsedMs($start));
        }

        return new ConnectionTestResult(ok: true, version: null, message: __('Connected.'), latency_ms: DriverHttp::elapsedMs($start));
    }

    /** No statistics in the standards: online = the DNS port accepts TCP. */
    public function getHealthMetrics(): NodeHealthDTO
    {
        $this->reach();

        return new NodeHealthDTO(online: true);
    }

    public function flushCache(?string $domain = null): bool
    {
        return false;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        $name = LocalRecords::name($zone->name);
        $plan = ZoneDiff::plan($zone, $this->dns()->axfr($name));
        $this->dns()->update($name, $plan['ops']);

        return new SyncResult(ok: true, message: $plan['changes'] === 0 ? __('Already up to date.') : __('RRsets updated.'), serial: $zone->serial, changes: $plan['changes']);
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        return SyncResult::applied(0, [__('RFC 2136 cannot delete zone :zone: remove it on the server.', ['zone' => LocalRecords::name($zoneName)])]);
    }

    public function pullZones(): array
    {
        $imported = [];
        foreach ($this->zones() as $name) {
            try {
                $imported[] = ZoneDiff::toImported($name.'.', $this->dns()->axfr($name), false);
            } catch (DriverException $e) {
                $imported[] = new ImportedZoneDTO(name: $name.'.', type: 'native', serial: 0, warnings: [$e->getMessage()]);
            }
        }

        return $imported;
    }

    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        return new SyncResult(ok: false, message: __('DNSSEC is not supported by the Generic RFC driver.'));
    }

    /**
     * @return list<string> lowercase, no trailing dot
     */
    public function zones(): array
    {
        $lines = preg_split('/[\s,]+/', (string) $this->connection->credential('zones', '')) ?: [];

        return array_values(array_unique(array_filter(array_map(LocalRecords::name(...), $lines), fn (string $z): bool => $z !== '')));
    }

    private function dns(): BindDns
    {
        [$host, $port] = $this->hostPort();
        $raw = base64_decode(trim((string) $this->connection->credential('tsig_secret', '')), true);
        if ($raw === false || $raw === '') {
            throw new DriverException(__('The :field credential must be the base64 secret of the key.', ['field' => 'tsig_secret']), retryable: false);
        }
        $algorithm = $this->connection->credential('tsig_algorithm') === 'hmac-sha512' ? 'hmac-sha512' : 'hmac-sha256';

        return new BindDns(str_contains($host, ':') ? "[{$host}]" : $host, $port, new Tsig(rtrim((string) $this->connection->credential('tsig_name', 'magicdns'), '.'), $raw, $algorithm), (int) config('drivers.http_timeout', 5));
    }

    private function reach(): void
    {
        [$host, $port] = $this->hostPort();
        $errno = 0;
        $error = '';
        $socket = @stream_socket_client('tcp://'.(str_contains($host, ':') ? "[{$host}]" : $host).":{$port}", $errno, $error, (int) config('drivers.http_timeout', 5));
        if ($socket === false) {
            throw new DriverException(__('DNS connection failed: :error', ['error' => $error]));
        }
        fclose($socket);
    }

    /**
     * `IP[:port]` / `[IPv6]:port` / hostname (default port 53), through the SSRF guard.
     *
     * @return array{0: string, 1: int}
     */
    private function hostPort(): array
    {
        $value = trim((string) $this->connection->endpoint);
        [$host, $port] = match (true) {
            preg_match('/^\[([^\]]+)\](?::(\d+))?$/', $value, $m) === 1 => [$m[1], (int) (($m[2] ?? '') ?: 53)],
            substr_count($value, ':') === 1 => [explode(':', $value)[0], (int) explode(':', $value)[1]],
            default => [$value, 53],
        };
        if ($host === '') {
            throw new DriverException(__('The node has no endpoint.'), retryable: false);
        }

        return [DriverHttp::safeHost(strtolower($host)), $port];
    }
}
