<?php

declare(strict_types=1);

namespace Modules\Telemetry\Actions;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Modules\Core\Settings\SecuritySettings;
use Modules\Telemetry\Contracts\QueryLogRepository;
use Modules\Telemetry\Enums\IncidentCategory;
use Modules\Telemetry\Enums\IncidentEventType;
use Modules\Telemetry\Enums\Severity;
use Modules\Telemetry\Models\AlertRule;
use Modules\Telemetry\Models\Incident;
use Modules\Telemetry\States\Acknowledged;
use Modules\Telemetry\States\Open;
use Modules\Telemetry\Support\QueryLogFilters;
use Modules\Zones\Actions\MaintainDnssecKeysAction;
use Modules\Zones\Jobs\MaintainDnssecJob;

/**
 * The detectors of docs/11 §5 (every minute). Per category: conditions found now open an incident, or touch the
 * active one with the same fingerprint (dedup); active incidents whose condition is gone auto-resolve (anomalies
 * after `resolve_after_minutes` quiet). Open (not acked) incidents escalate one severity level every
 * `escalate_after_minutes`. Disabled rules are skipped (their incidents are left as they are).
 *
 * @phpstan-type Condition array{fingerprint: string, title: string, details: string, node_id: string|null, zone_id: string|null, trace: array{node?: string, client?: string}|null, severity?: Severity}
 */
final readonly class RunDetectorsAction
{
    private const int TRACE_MINUTES = 5;

    private const int TRACE_ROWS = 200;

    public function __construct(
        private QueryLogRepository $logs,
        private ResolveIncidentAction $resolve,
        private NotifyIncidentAction $notify,
    ) {}

    public function handle(): void
    {
        foreach (AlertRule::query()->where('enabled', true)->get() as $rule) {
            $conditions = match ($rule->category) {
                IncidentCategory::HeartbeatLost => $this->heartbeatLost($rule),
                IncidentCategory::SyncFailed => $this->syncFailed($rule),
                IncidentCategory::AnomalyNxdomain => $this->nxdomain($rule),
                IncidentCategory::AnomalyTunneling => $this->tunneling($rule),
                IncidentCategory::AnomalyBurst => $this->burst($rule),
                IncidentCategory::BlocklistFailed => $this->blocklistFailed(),
                IncidentCategory::DriverSync => $this->driverSync(),
                IncidentCategory::TlsCertExpiring => $this->tlsCertExpiring(),
                IncidentCategory::DnssecKeyExpiring => $this->dnssecKeyExpiring(),
                IncidentCategory::DnssecResignLate => $this->dnssecResignLate(),
                IncidentCategory::TsigRotationDue => $this->tsigRotationDue(),
                IncidentCategory::ConfigRejected => $this->configRejected(),
                // Node alerts only (SyncNodeAlertsAction): no detector, nothing to sync here.
                IncidentCategory::UpstreamDown, IncidentCategory::CacheExhausted => null,
            };
            if ($conditions !== null) {
                $this->sync($rule, $conditions);
            }
        }
    }

    /**
     * @param  list<Condition>  $conditions
     */
    private function sync(AlertRule $rule, array $conditions): void
    {
        $now = now();
        $active = Incident::query()->where('category', $rule->category)->whereState('status', [Open::class, Acknowledged::class])
            ->get()->reject(fn (Incident $i): bool => SyncNodeAlertsAction::isNodeAlert($i->fingerprint))->keyBy('fingerprint');

        foreach ($conditions as $condition) {
            $incident = $active->get($condition['fingerprint']);

            if ($incident === null) {
                $incident = Incident::query()->create([
                    'node_id' => $condition['node_id'],
                    'zone_id' => $condition['zone_id'],
                    'severity' => $condition['severity'] ?? $rule->severity,
                    'category' => $rule->category,
                    'title' => $condition['title'],
                    'details' => $condition['details'],
                    'trace_logs' => $condition['trace'] === null ? null : $this->trace($condition['trace']),
                    'fingerprint' => $condition['fingerprint'],
                    'last_seen_at' => $now,
                ]);
                $incident->record(IncidentEventType::Opened, $condition['details']);
                $this->notify->handle($incident, 'opened');

                continue;
            }

            $incident->forceFill(['last_seen_at' => $now, 'occurrences' => $incident->occurrences + 1, 'details' => $condition['details']]);
            // Expiry detectors raise warn → crit as the date gets closer.
            if (isset($condition['severity']) && $condition['severity']->rank() > $incident->severity->rank()) {
                $incident->severity = $condition['severity'];
            }
            $incident->save();
            $this->escalate($rule, $incident);
        }

        $quietMinutes = $rule->category->isAnomaly() ? (int) $rule->threshold('resolve_after_minutes', 15) : 0;
        $seen = array_column($conditions, 'fingerprint');
        foreach ($active->reject(fn (Incident $i): bool => in_array($i->fingerprint, $seen, true)) as $incident) {
            if ($incident->last_seen_at->lte($now->copy()->subMinutes($quietMinutes))) {
                $this->resolve->handle($incident, null, null, auto: true);
            }
        }
    }

    private function escalate(AlertRule $rule, Incident $incident): void
    {
        $after = (int) $rule->threshold('escalate_after_minutes');
        $next = $incident->severity->next();
        if ($after <= 0 || $next === null || ! $incident->status instanceof Open) {
            return;
        }

        $done = $incident->events()->where('type', IncidentEventType::Escalated)->count();
        if ($incident->created_at->diffInMinutes(now()) < $after * ($done + 1)) {
            return;
        }

        $message = __('Severity raised from :from to :to (open for :minutes min without ACK).', [
            'from' => strtoupper($incident->severity->value), 'to' => strtoupper($next->value),
            'minutes' => (string) (int) $incident->created_at->diffInMinutes(now()),
        ]);
        $incident->forceFill(['severity' => $next])->save();
        $incident->record(IncidentEventType::Escalated, $message);
        $this->notify->handle($incident, 'escalated');
    }

    /**
     * @return list<Condition>
     */
    private function heartbeatLost(AlertRule $rule): array
    {
        $seconds = (int) $rule->threshold('seconds', 60);

        // shortcut: reads Nodes' table directly (no Nodes read contract yet), like ReconcileNodeStateJob does with zones.
        return DB::table('nodes')
            ->whereIn('status', ['online', 'degraded', 'offline'])
            ->where(fn ($q) => $q->whereNull('last_heartbeat_at')->orWhere('last_heartbeat_at', '<', now()->subSeconds($seconds)))
            ->orderBy('name')
            ->get(['id', 'name', 'last_heartbeat_at'])
            ->map(fn (object $node): array => [
                'fingerprint' => 'heartbeat_lost:'.$node->id,
                'title' => __('Heartbeat lost: :node', ['node' => $node->name]),
                'details' => __('No heartbeat for more than :seconds s (last: :last).', [
                    'seconds' => (string) $seconds, 'last' => $node->last_heartbeat_at === null ? '—' : (string) $node->last_heartbeat_at,
                ]),
                'node_id' => (string) $node->id,
                'zone_id' => null,
                'trace' => ['node' => (string) $node->id],
            ])->values()->all();
    }

    /**
     * @return list<Condition>
     */
    private function syncFailed(AlertRule $rule): array
    {
        $lagMs = (int) $rule->threshold('lag_seconds', 300) * 1000;

        // shortcut: reads Nodes' and Zones' tables directly (no read contracts yet).
        return DB::table('node_zone_sync as s')
            ->join('nodes as n', 'n.id', '=', 's.node_id')
            ->join('zones as z', 'z.id', '=', 's.zone_id')
            ->whereIn('n.status', ['online', 'degraded'])
            ->where('n.driver_type', 'magic-dns') // external nodes: driver_sync
            ->where(fn ($q) => $q->where('s.status', 'failed')->orWhere('s.lag_ms', '>', $lagMs))
            ->orderBy('n.name')->orderBy('z.name')
            ->get(['s.node_id', 's.zone_id', 'n.name as node_name', 'z.name as zone_name', 's.status', 's.lag_ms', 's.last_error'])
            ->map(fn (object $s): array => [
                'fingerprint' => 'sync_failed:'.$s->node_id.':'.$s->zone_id,
                'title' => __('Zone :zone out of sync on :node', ['zone' => $s->zone_name, 'node' => $s->node_name]),
                'details' => $s->status === 'failed'
                    ? __('Synchronization failed: :error', ['error' => $s->last_error ?? '—'])
                    : __('Replication lag of :seconds s.', ['seconds' => (string) intdiv((int) $s->lag_ms, 1000)]),
                'node_id' => (string) $s->node_id,
                'zone_id' => (string) $s->zone_id,
                'trace' => ['node' => (string) $s->node_id],
            ])->values()->all();
    }

    /**
     * DGA-like behaviour: many NXDOMAIN answers, most of the client's traffic.
     *
     * @return list<Condition>
     */
    private function nxdomain(AlertRule $rule): array
    {
        $minutes = (int) $rule->threshold('window_minutes', 5);
        $ratio = (float) $rule->threshold('min_ratio', 0.5);
        $clients = $this->logs->clientActivity(now()->subMinutes($minutes), PHP_INT_MAX, (int) $rule->threshold('min_nxdomain', 100), PHP_INT_MAX);

        return $this->clientConditions($rule, array_filter($clients, fn (array $c): bool => $ratio <= $c['nxdomain'] / max(1, $c['total'])),
            fn (array $c): string => __(':count NXDOMAIN of :total queries in :minutes min (:ratio%).', [
                'count' => (string) $c['nxdomain'], 'total' => (string) $c['total'], 'minutes' => (string) $minutes,
                'ratio' => (string) round(100 * $c['nxdomain'] / max(1, $c['total'])),
            ]), __('NXDOMAIN anomaly (possible DGA): :client'));
    }

    /**
     * @return list<Condition>
     */
    private function tunneling(AlertRule $rule): array
    {
        $minutes = (int) $rule->threshold('window_minutes', 5);
        $clients = $this->logs->clientActivity(now()->subMinutes($minutes), PHP_INT_MAX, PHP_INT_MAX, (int) $rule->threshold('min_queries', 20));

        return $this->clientConditions($rule, $clients,
            fn (array $c): string => __(':count queries with high-entropy labels in :minutes min.', ['count' => (string) $c['flagged'], 'minutes' => (string) $minutes]),
            __('Possible DNS tunneling: :client'));
    }

    /**
     * @return list<Condition>
     */
    private function burst(AlertRule $rule): array
    {
        $minutes = (int) $rule->threshold('window_minutes', 1);
        $clients = $this->logs->clientActivity(now()->subMinutes($minutes), (int) $rule->threshold('min_queries', 3000), PHP_INT_MAX, PHP_INT_MAX);

        return $this->clientConditions($rule, $clients,
            fn (array $c): string => __(':count queries in :minutes min.', ['count' => (string) $c['total'], 'minutes' => (string) $minutes]),
            __('Query burst: :client'));
    }

    /**
     * @param  array<int, array{client_ip: string, node_id: string, total: int, nxdomain: int, flagged: int}>  $clients
     * @param  callable(array{client_ip: string, node_id: string, total: int, nxdomain: int, flagged: int}): string  $details
     * @return list<Condition>
     */
    private function clientConditions(AlertRule $rule, array $clients, callable $details, string $title): array
    {
        return array_values(array_map(fn (array $c): array => [
            'fingerprint' => $rule->category->value.':'.$c['client_ip'],
            'title' => str_replace(':client', $c['client_ip'], $title),
            'details' => $details($c),
            // The busiest node of the client: context for the trace, not necessarily at fault.
            'node_id' => $this->nodeExists($c['node_id']) ? $c['node_id'] : null,
            'zone_id' => null,
            'trace' => ['client' => $c['client_ip']],
        ], $clients));
    }

    /**
     * @return list<Condition>
     */
    private function blocklistFailed(): array
    {
        // shortcut: reads Filtering's table directly (no Filtering read contract yet).
        return DB::table('blocklists')->where('enabled', true)->whereNotNull('last_error')->orderBy('name')
            ->get(['id', 'name', 'last_error'])
            ->map(fn (object $list): array => [
                'fingerprint' => 'blocklist_failed:'.$list->id,
                'title' => __('Blocklist update failed: :name', ['name' => $list->name]),
                'details' => (string) $list->last_error,
                'node_id' => null,
                'zone_id' => null,
                'trace' => null,
            ])->values()->all();
    }

    /**
     * Zone links of external nodes whose push job gave up (status failed, docs/13 §2), whatever the node state:
     * the failure may be what took it down. Resolves when a later push succeeds or the link is removed.
     *
     * @return list<Condition>
     */
    private function driverSync(): array
    {
        // shortcut: reads Nodes' and Zones' tables directly (no read contracts yet), like syncFailed().
        return DB::table('node_zone_sync as s')
            ->join('nodes as n', 'n.id', '=', 's.node_id')
            ->join('zones as z', 'z.id', '=', 's.zone_id')
            ->where('n.driver_type', '<>', 'magic-dns')
            ->whereNotIn('n.status', ['isolated', 'maintenance'])
            ->where('s.status', 'failed')
            ->orderBy('n.name')->orderBy('z.name')
            ->get(['s.node_id', 's.zone_id', 'n.name as node_name', 'n.driver_type', 'z.name as zone_name', 's.last_error'])
            ->map(fn (object $s): array => [
                'fingerprint' => 'driver_sync:'.$s->node_id.':'.$s->zone_id,
                'title' => __('Driver sync failed: :zone on :node', ['zone' => $s->zone_name, 'node' => $s->node_name]),
                'details' => __('The :driver driver could not apply the zone: :error', ['driver' => $s->driver_type, 'error' => $s->last_error ?? '—']),
                'node_id' => (string) $s->node_id,
                'zone_id' => (string) $s->zone_id,
                'trace' => null,
            ])->values()->all();
    }

    /**
     * TLS certificates expiring in < 14 days (warn) / < 3 days or expired (crit).
     *
     * @return list<Condition>
     */
    private function tlsCertExpiring(): array
    {
        // shortcut: reads Nodes' table directly (no Nodes read contract yet).
        return DB::table('tls_certificates')->whereNotNull('not_after')->where('not_after', '<', now()->addDays(14))
            ->orderBy('name')->get(['id', 'name', 'not_after'])
            ->map(fn (object $c): array => self::expiry('tls_cert_expiring:'.$c->id, __('TLS certificate expiring: :name', ['name' => $c->name]), (string) $c->not_after, null))
            ->values()->all();
    }

    /**
     * Active ZSKs whose scheduled rollover (activation + ZSK lifetime) is due in < 14 days (warn) / < 3 days or
     * overdue (crit).
     *
     * shortcut: ZSK only (KSK rollovers are manual until the DNSSEC policy of C35 adds a KSK period).
     *
     * @return list<Condition>
     */
    private function dnssecKeyExpiring(): array
    {
        $lifetime = MaintainDnssecKeysAction::ZSK_LIFETIME_DAYS;

        // shortcut: reads Zones' tables directly (no Zones read contract yet).
        return DB::table('dnssec_keys as k')->join('zones as z', 'z.id', '=', 'k.zone_id')
            ->where('z.dnssec_enabled', true)->where('k.role', 'zsk')->where('k.state', 'active')->whereNull('k.inactive_at')
            ->where('k.activated_at', '<', now()->subDays($lifetime - 14))
            ->orderBy('z.name')->get(['k.id', 'k.zone_id', 'k.key_tag', 'k.activated_at', 'z.name as zone_name'])
            ->map(fn (object $k): array => self::expiry(
                'dnssec_key_expiring:'.$k->id,
                __('DNSSEC key :tag of :zone due for rotation', ['tag' => (string) $k->key_tag, 'zone' => $k->zone_name]),
                (string) Carbon::parse((string) $k->activated_at)->addDays($lifetime), (string) $k->zone_id,
            ))->values()->all();
    }

    /**
     * Signed zones whose latest revision is older than validity − re-sign margin + 1 day: the signatures served by the
     * nodes are about to expire (MaintainDnssecJob re-signs every RESIGN_DAYS).
     *
     * @return list<Condition>
     */
    private function dnssecResignLate(): array
    {
        $days = MaintainDnssecJob::RESIGN_DAYS + 1;

        // shortcut: reads Zones' tables directly (no Zones read contract yet).
        return DB::table('zones as z')->where('z.dnssec_enabled', true)
            ->whereNotExists(fn ($q) => $q->from('zone_revisions as r')->whereColumn('r.zone_id', 'z.id')->where('r.created_at', '>', now()->subDays($days)))
            ->orderBy('z.name')->get(['z.id', 'z.name'])
            ->map(fn (object $z): array => [
                'fingerprint' => 'dnssec_resign_late:'.$z->id,
                'title' => __('DNSSEC re-signing late: :zone', ['zone' => $z->name]),
                'details' => __('No signed revision for more than :days days.', ['days' => (string) $days]),
                'node_id' => null,
                'zone_id' => (string) $z->id,
                'trace' => null,
            ])->values()->all();
    }

    /**
     * TSIG keys older than SecuritySettings::tsig_rotation_days.
     *
     * @return list<Condition>
     */
    private function tsigRotationDue(): array
    {
        $days = app(SecuritySettings::class)->tsig_rotation_days;

        // shortcut: key age = created_at until TSIG rotation (C37) stamps a rotation date. Reads Zones' table directly.
        return DB::table('tsig_keys')->where('created_at', '<', now()->subDays($days))->orderBy('name')->get(['id', 'name', 'created_at'])
            ->map(fn (object $k): array => [
                'fingerprint' => 'tsig_rotation_due:'.$k->id,
                'title' => __('TSIG key rotation due: :name', ['name' => $k->name]),
                'details' => __('Not rotated for more than :days days (since :since).', ['days' => (string) $days, 'since' => (string) $k->created_at]),
                'node_id' => null,
                'zone_id' => null,
                'trace' => null,
            ])->values()->all();
    }

    /**
     * magic-dnsd nodes still on an older configuration revision more than 5 minutes after it changed (0 = the node
     * manages its configuration locally: not a rejection).
     *
     * @return list<Condition>
     */
    private function configRejected(): array
    {
        // shortcut: reads Nodes' tables directly (no Nodes read contract yet).
        return DB::table('nodes as n')->join('node_configs as c', 'c.node_id', '=', 'n.id')
            ->whereIn('n.status', ['online', 'degraded'])
            ->where('n.applied_config_revision', '>', 0)
            ->whereColumn('n.applied_config_revision', '<', 'c.revision')
            ->where('c.updated_at', '<', now()->subMinutes(5))
            ->orderBy('n.name')->get(['n.id', 'n.name', 'n.applied_config_revision', 'c.revision'])
            ->map(fn (object $n): array => [
                'fingerprint' => 'config_rejected:'.$n->id,
                'title' => __('Configuration not applied: :node', ['node' => $n->name]),
                'details' => __('The node still applies revision :applied (current: :revision).', ['applied' => (string) $n->applied_config_revision, 'revision' => (string) $n->revision]),
                'node_id' => (string) $n->id,
                'zone_id' => null,
                'trace' => ['node' => (string) $n->id],
            ])->values()->all();
    }

    /**
     * @return Condition
     */
    private static function expiry(string $fingerprint, string $title, string $at, ?string $zoneId): array
    {
        $when = Carbon::parse($at);

        return [
            'fingerprint' => $fingerprint,
            'title' => $title,
            'details' => $when->isPast()
                ? __('Expired on :date.', ['date' => $when->toIso8601ZuluString()])
                : __('Expires on :date (:days days).', ['date' => $when->toIso8601ZuluString(), 'days' => (string) (int) now()->diffInDays($when)]),
            'node_id' => null,
            'zone_id' => $zoneId,
            'trace' => null,
            'severity' => $when->lt(now()->addDays(3)) ? Severity::Crit : Severity::Warn,
        ];
    }

    private function nodeExists(string $nodeId): bool
    {
        return DB::table('nodes')->where('id', $nodeId)->exists();
    }

    /**
     * Terminal-style snapshot of the node's/client's latest queries (oldest first).
     *
     * @param  array{node?: string, client?: string}  $scope
     */
    private function trace(array $scope): ?string
    {
        $filters = QueryLogFilters::fromArray([
            'node' => $scope['node'] ?? null,
            'client' => $scope['client'] ?? null,
            'from' => now()->subMinutes(self::TRACE_MINUTES)->toIso8601ZuluString(),
        ]);
        $rows = array_reverse($this->logs->search($filters, self::TRACE_ROWS)['rows']);

        if ($rows === []) {
            return null;
        }

        return implode("\n", array_map(fn (array $r): string => sprintf(
            '%s %-39s %-5s %-6s %-9s %-8s %7dµs %s%s',
            substr($r['logged_at'], 11, 12), $r['client_ip'] ?? '-', strtoupper($r['protocol']), $r['qtype'], $r['rcode'],
            strtoupper($r['source']), $r['latency_us'], $r['qname'], $r['matched_rule'] === null ? '' : '  ['.$r['matched_rule'].']',
        ), $rows));
    }
}
