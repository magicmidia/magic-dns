<?php

declare(strict_types=1);

namespace Modules\Nodes\Models;

use App\Models\User;
use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Attributes\UsePolicy;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use Modules\Core\Enums\Permission;
use Modules\Core\Support\TeamAccess;
use Modules\Drivers\Support\DriverManager;
use Modules\Nodes\Policies\NodePolicy;
use Modules\Nodes\States\NodeState;
use Spatie\Activitylog\Models\Concerns\LogsActivity;
use Spatie\Activitylog\Support\LogOptions;
use Spatie\ModelStates\HasStates;

/**
 * @property string $id
 * @property string $name
 * @property string|null $cluster_id
 * @property NodeState $status
 * @property string|null $version
 * @property Carbon|null $last_heartbeat_at
 * @property array{recursion_enabled: bool, entries: int, hits: int, misses: int}|null $cache_stats
 * @property string $driver_type
 * @property string $sync_mode managed | import_only | monitor_only (external nodes, docs/13 §2)
 * @property string|null $endpoint
 * @property array<string, mixed>|null $credentials_encrypted never serialized nor logged
 * @property string|null $isolation_reason
 * @property Carbon|null $isolated_at
 * @property string|null $isolated_by
 * @property array<string, mixed>|null $metrics NodeMetrics of the last heartbeat (docs/16 P6)
 * @property list<array{kind: string, severity: string, subject: string, message: string, since_unix: int}>|null $alerts
 * @property int $applied_config_revision 0 = configuration managed locally (TOML)
 * @property int|null $filter_revision
 * @property list<string>|null $filter_warnings
 * @property array{revision: int|null, synced_at: string, ok: bool, message: string|null, warnings: list<string>}|null $filter_sync
 * @property string|null $query_log_cursor external engines' query log position (PollDriverQueryLogsJob)
 * @property string|null $label
 * @property string|null $location
 * @property string|null $environment production | staging | development | lab
 * @property array{interval_seconds: int, timeout_ms: int, test_query: string|null, lag_threshold_seconds: int, alert: bool, withdraw_ns: bool}|null $monitoring
 * @property array{failures?: int, checked_at?: string, last_error?: string|null, withdrawn?: list<array{zone_id: string, name: string, content: string, ttl: int}>, withdrawn_at?: string|null}|null $monitoring_state
 * @property list<string>|null $server_roles declared roles (SERVER_ROLES); null = derived from the capabilities
 * @property array<string, array<string, mixed>>|null $service declared transfer / resolution / protocols (M-SRV form)
 */
#[Fillable([
    'cluster_id', 'name', 'role', 'driver_type', 'sync_mode', 'endpoint', 'ipv4', 'ipv6',
    'credentials_encrypted', 'capabilities', 'status', 'version', 'last_heartbeat_at', 'cache_stats',
    'isolation_reason', 'isolated_at', 'isolated_by', 'metrics', 'alerts', 'applied_config_revision', 'filter_revision',
    'filter_warnings', 'filter_sync', 'label', 'location', 'environment', 'monitoring', 'monitoring_state', 'server_roles', 'service',
])]
#[UsePolicy(NodePolicy::class)]
#[Hidden(['credentials_encrypted'])]
class Node extends Model
{
    use HasStates, HasUlids, LogsActivity;

    /** Node names double as the certificate's SAN DNS, so they must be hostname-shaped. */
    public const string NAME_PATTERN = '/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/';

    /** Roles declared on the add-server form (M-SRV, docs/16 C32). */
    public const array SERVER_ROLES = ['authoritative_primary', 'authoritative_secondary', 'recursive', 'filter'];

    /**
     * `{node}` accepts the ULID or the node name (docs/08).
     *
     * @param  mixed  $value
     * @param  string|null  $field
     */
    public function resolveRouteBinding($value, $field = null): ?Model
    {
        if ($field !== null) {
            return parent::resolveRouteBinding($value, $field);
        }

        $value = (string) $value;
        $byId = Str::isUlid($value) ? self::query()->find(strtolower($value)) : null;

        // Lookup by name is a convenience of the public API only; internal routes (node certificates)
        // must address nodes strictly by id.
        if ($byId !== null || ! request()->is('api/*')) {
            return $byId;
        }

        return self::query()->where('name', $value)->first();
    }

    /**
     * @return BelongsTo<Cluster, $this>
     */
    public function cluster(): BelongsTo
    {
        return $this->belongsTo(Cluster::class);
    }

    /**
     * @return HasMany<NodeZoneSync, $this>
     */
    public function zoneSyncs(): HasMany
    {
        return $this->hasMany(NodeZoneSync::class);
    }

    /**
     * Heartbeat cache counters (cumulative since daemon start) plus the derived hit ratio, or null for daemons without cache.
     *
     * @return array{recursion_enabled: bool, entries: int, hits: int, misses: int, hit_ratio: float|null}|null
     */
    public function cacheSummary(): ?array
    {
        $stats = $this->cache_stats;

        if ($stats === null) {
            return null;
        }

        $lookups = $stats['hits'] + $stats['misses'];

        // Rebuilt explicitly: jsonb does not keep key order, the API shape should.
        return [
            'recursion_enabled' => $stats['recursion_enabled'],
            'entries' => $stats['entries'],
            'hits' => $stats['hits'],
            'misses' => $stats['misses'],
            'hit_ratio' => $lookups > 0 ? round($stats['hits'] / $lookups, 4) : null,
        ];
    }

    /**
     * Operated by a driver over its own API (docs/13 §2), not by magic-dnsd through the gateway.
     */
    public function isExternal(): bool
    {
        return $this->driver_type !== DriverManager::NATIVE;
    }

    /**
     * Configuration state shown in the Web (docs/16 C6): not_applicable (external engine), local (the node reports
     * revision 0: TOML only), applied, pending (behind the resolved revision).
     */
    public function configState(int $revision): string
    {
        return match (true) {
            $this->isExternal() => 'not_applicable',
            $this->applied_config_revision === 0 => 'local',
            $this->applied_config_revision >= $revision => 'applied',
            default => 'pending',
        };
    }

    /**
     * Tabs of the server list this node shows under (authoritative | recursive | filter): from the declared roles, else
     * derived from the driver's capabilities like the UI's `hasRole` (nodes added before the roles were declared).
     *
     * @param  array<string, bool>  $capabilities
     * @return list<string>
     */
    public function roleFilters(array $capabilities): array
    {
        if ($this->server_roles !== null && $this->server_roles !== []) {
            return array_values(array_unique(array_map(fn (string $role): string => str_starts_with($role, 'authoritative') ? 'authoritative' : $role, $this->server_roles)));
        }

        return array_keys(array_filter([
            'authoritative' => $capabilities['zones'] ?? false,
            'recursive' => $capabilities['forward_zones'] ?? false,
            'filter' => ($capabilities['filtering_lists'] ?? false) || ($capabilities['filtering_rules'] ?? false) || ($capabilities['filtering_clients'] ?? false),
        ]));
    }

    /**
     * @return HasOne<NodeConfig, $this>
     */
    public function nodeConfig(): HasOne
    {
        return $this->hasOne(NodeConfig::class);
    }

    /**
     * Resolved config revision vs. the one the daemon reports (docs/16 C6).
     *
     * @return array{revision: int, applied_revision: int, state: string}
     */
    public function configSummary(): array
    {
        $revision = (int) $this->nodeConfig?->revision;

        return ['revision' => $revision, 'applied_revision' => $this->applied_config_revision, 'state' => $this->configState($revision)];
    }

    /**
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function external(Builder $query): void
    {
        $query->where('driver_type', '<>', DriverManager::NATIVE);
    }

    /**
     * Nodes the user may access with $permission: all with a global role, else those in their teams' clusters.
     *
     * @param  Builder<self>  $query
     */
    #[Scope]
    protected function visibleTo(Builder $query, User $user, Permission $permission = Permission::NodesView): void
    {
        TeamAccess::constrainClusters($query, $user, $permission, 'nodes.cluster_id');
    }

    public function getActivitylogOptions(): LogOptions
    {
        // Heartbeat columns (version, last_heartbeat_at) change every few seconds: not audited. `status` compared raw:
        // two NodeState objects never compare equal (they hold their model), so every heartbeat logged online → online.
        return LogOptions::defaults()->logOnly(['name', 'cluster_id', 'role', 'status', 'isolation_reason', 'label', 'location', 'environment', 'monitoring', 'server_roles', 'service'])->useAttributeRawValues(['status'])
            ->logOnlyDirty()->dontLogEmptyChanges();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'status' => NodeState::class,
            'credentials_encrypted' => 'encrypted:array',
            'capabilities' => 'array',
            'cache_stats' => 'array',
            'last_heartbeat_at' => 'datetime',
            'isolated_at' => 'datetime',
            'metrics' => 'array',
            'alerts' => 'array',
            'applied_config_revision' => 'integer',
            'filter_revision' => 'integer',
            'filter_warnings' => 'array',
            'filter_sync' => 'array',
            'monitoring' => 'array',
            'monitoring_state' => 'array',
            'server_roles' => 'array',
            'service' => 'array',
        ];
    }
}
