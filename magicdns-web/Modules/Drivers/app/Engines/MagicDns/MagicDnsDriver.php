<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\MagicDns;

use Illuminate\Support\Carbon;
use Modules\Core\Support\Dialect;
use Modules\Drivers\Contracts\AuthoritativeDriverInterface;
use Modules\Drivers\Contracts\FilteringDriverInterface;
use Modules\Drivers\Contracts\ForwardingDriverInterface;
use Modules\Drivers\Data\ConnectionTestResult;
use Modules\Drivers\Data\DriverCapabilitiesDTO;
use Modules\Drivers\Data\NodeHealthDTO;
use Modules\Drivers\Data\QueryLogPage;
use Modules\Drivers\Data\SyncResult;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverConnection;

/**
 * magic-dnsd: a thin driver. Zones and filters reach it through the gateway/NATS (ADR-010), so writes are no-ops;
 * health comes from its heartbeat; cache flush is the existing NATS command (gateway LISTENs, docs/07 §3).
 */
final readonly class MagicDnsDriver implements AuthoritativeDriverInterface, FilteringDriverInterface, ForwardingDriverInterface
{
    /** Same limit as ReconcileNodeStateJob / the heartbeat_lost detector. */
    private const int HEARTBEAT_SECONDS = 60;

    public function __construct(private DriverConnection $connection) {}

    public function key(): string
    {
        return 'magic-dns';
    }

    public function connection(): DriverConnection
    {
        return $this->connection;
    }

    public function capabilities(): DriverCapabilitiesDTO
    {
        return new DriverCapabilitiesDTO(
            zones: true, dnssec: true, forward_zones: true, filtering_lists: true, filtering_rules: true,
            filtering_clients: true, safe_search: true, rewrites: true, health: true, cache_flush: true, query_logs: true,
        );
    }

    public function credentialFields(): array
    {
        // Registered with a one-time token (Topology), not with credentials.
        return [];
    }

    public function testConnection(): ConnectionTestResult
    {
        $health = $this->getHealthMetrics();
        $last = $this->connection->state['last_heartbeat_at'] ?? null;

        return new ConnectionTestResult(
            ok: $health->online,
            version: $health->version,
            message: $health->online
                ? __('Heartbeat received at :time.', ['time' => (string) $last])
                : __('No heartbeat in the last :seconds s.', ['seconds' => (string) self::HEARTBEAT_SECONDS]),
        );
    }

    public function getHealthMetrics(): NodeHealthDTO
    {
        $state = $this->connection->state;
        $last = isset($state['last_heartbeat_at']) ? Carbon::parse($state['last_heartbeat_at']) : null;
        $cache = $state['cache_stats'] ?? null;

        return new NodeHealthDTO(
            online: $last !== null && $last->gte(now()->subSeconds(self::HEARTBEAT_SECONDS)),
            version: $state['version'] ?? null,
            cache_entries: is_array($cache) && isset($cache['entries']) ? (int) $cache['entries'] : null,
        );
    }

    public function flushCache(?string $domain = null): bool
    {
        Dialect::notify('magicdns_node_command', ['node_id' => $this->connection->nodeId, 'command' => 'cache_flush', 'domain' => $domain]);

        return true;
    }

    public function pushZone(ZoneDTO $zone): SyncResult
    {
        return $this->viaGateway();
    }

    public function deleteZone(string $zoneName): SyncResult
    {
        return $this->viaGateway();
    }

    public function pullZones(): array
    {
        return [];
    }

    public function enableDnssec(string $zoneName, array $options = []): SyncResult
    {
        return $this->viaGateway();
    }

    public function pushForwardZone(ZoneDTO $zone): SyncResult
    {
        return $this->viaGateway();
    }

    public function deleteForwardZone(string $zoneName): SyncResult
    {
        return $this->viaGateway();
    }

    public function syncBlocklists(array $blocklistBundles): SyncResult
    {
        return $this->viaGateway();
    }

    public function syncFilterPolicies(array $policies): SyncResult
    {
        return $this->viaGateway();
    }

    public function syncCustomRewrites(array $rewrites): SyncResult
    {
        return $this->viaGateway();
    }

    /** magic-dnsd ships its own query logs through the gateway (COPY): nothing to poll. */
    public function fetchQueryLogs(?string $cursor, int $limit = 1000): QueryLogPage
    {
        return new QueryLogPage(cursor: $cursor);
    }

    private function viaGateway(): SyncResult
    {
        return new SyncResult(ok: true, message: __('Synchronized by the gateway.'));
    }
}
