<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Events\ZoneUpdatedEvent;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\TsigKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneRevision;

/**
 * Bumps the SOA serial, stores an immutable snapshot of the enabled records and announces the change.
 * Callers run it inside their own transaction so record change + revision are atomic.
 * Always yields a new serial, even with no change: DNSSEC re-signing (MaintainDnssecJob) relies on it.
 * Manual publication (docs/16 C34): on a zone that publishes manually, the records table is the draft, so a publish
 * without explicit $records keeps the records of the last revision (SOA, DNSSEC, clusters… still go out); drafts reach
 * the nodes only through PublishPendingChangesAction (or "publish now" of one record).
 */
final class PublishZoneAction
{
    /**
     * @param  list<string>  $removedClusters  clusters that stopped receiving the zone (UpdateZoneClustersAction)
     * @param  list<array<string, mixed>>|null  $records  records to publish (manual publication); null = see class doc
     */
    public function handle(Zone $zone, ?string $actorId = null, array $removedClusters = [], ?array $records = null): ZoneRevision
    {
        return DB::transaction(function () use ($zone, $actorId, $removedClusters, $records): ZoneRevision {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);

            $zone->serial = $zone->nextSerial();
            $zone->save();

            $previous = $zone->revisions()->latest('serial')->first();
            $snapshot = $this->snapshot($zone);
            if ($records !== null) {
                $snapshot['records'] = self::sorted($records);
            } elseif ($zone->publishesManually() && $previous !== null) {
                $snapshot['records'] = $previous->snapshot['records'] ?? [];
            }

            $revision = $zone->revisions()->create([
                'serial' => $zone->serial,
                'snapshot' => $snapshot,
                'diff_summary' => $this->diff($previous?->snapshot['records'] ?? [], $snapshot['records']),
                'created_by' => $actorId,
            ]);

            DB::afterCommit(fn () => ZoneUpdatedEvent::dispatch($zone->id, $revision->id, $zone->serial, $removedClusters));

            return $revision;
        });
    }

    /**
     * What a revision of the zone's current state holds (also the import preview's "after" side).
     *
     * @return array{type: string, forwarders: list<string>, soa: array<string, mixed>, records: list<array<string, mixed>>, dnssec: array<string, mixed>, transfer?: array<string, mixed>, tsig_key?: string|null}
     */
    public function snapshot(Zone $zone): array
    {
        $records = $zone->records()->where('disabled', false)->orderBy('name')->orderBy('type')->orderBy('content')->get()
            ->map(self::row(...))->values()->all();

        // docs/09: type + forwarders (stub masters go here too); soa stays for contract v1 stability.
        return [
            'type' => $zone->type->value,
            'forwarders' => $zone->destinations(),
            'soa' => $this->soa($zone),
            'records' => $records,
            ...$this->security($zone),
        ];
    }

    /**
     * A record as revisions store it.
     *
     * @return array{name: string, type: string, content: string, ttl: int, priority: int|null}
     */
    public static function row(Record $record): array
    {
        return [
            'name' => $record->name,
            'type' => $record->type->value,
            'content' => $record->content,
            'ttl' => $record->ttl,
            'priority' => $record->priority,
        ];
    }

    /**
     * Records published by the zone's latest revision ([] before the first one).
     *
     * @return list<array<string, mixed>>
     */
    public static function publishedRecords(Zone $zone): array
    {
        return $zone->revisions()->latest('serial')->first()->snapshot['records'] ?? [];
    }

    /**
     * Same order as snapshot(): name, type, content.
     *
     * @param  list<array<string, mixed>>  $records
     * @return list<array<string, mixed>>
     */
    public static function sorted(array $records): array
    {
        usort($records, fn (array $a, array $b): int => [(string) $a['name'], (string) $a['type'], (string) $a['content']]
            <=> [(string) $b['name'], (string) $b['type'], (string) $b['content']]);

        return $records;
    }

    /**
     * docs/12: `dnssec` on every zone (signing is native-only); `transfer` on native zones (own ACL/key, else the
     * TransferSettings defaults, docs/16 C31); `tsig_key` on slave zones. TSIG keys travel by name; the gateway resolves
     * them through gw_v1_tsig_keys.
     *
     * @return array{dnssec: array<string, mixed>, transfer?: array<string, mixed>, tsig_key?: string|null}
     */
    private function security(Zone $zone): array
    {
        $native = $zone->type === ZoneType::Native;
        $keyName = fn (?string $id): ?string => $id === null ? null : TsigKey::query()->whereKey($id)->value('name');
        $transfer = $zone->effectiveTransfer();

        return [
            'dnssec' => [
                'enabled' => $native && $zone->dnssec_enabled,
                'algorithm' => $zone->dnssec_algorithm->value,
                'denial' => $zone->dnssec_denial->value,
            ],
            ...match ($zone->type) {
                ZoneType::Native, ZoneType::Catalog => ['transfer' => [
                    'allow' => $transfer['allow'],
                    'also_notify' => $zone->also_notify,
                    'tsig_key' => $keyName($transfer['tsig_key_id']),
                    // RollbackZoneAction must not turn the default ACL into the zone's own.
                    'allow_inherited' => $transfer['inherited_allow'],
                ]],
                ZoneType::Slave => ['tsig_key' => $keyName($zone->tsig_key_id)],
                default => [],
            },
        ];
    }

    /**
     * @return array<string, int|string|null>
     */
    private function soa(Zone $zone): array
    {
        return [
            'primary_ns' => $zone->soa_primary_ns,
            'admin_email' => $zone->soa_admin_email,
            'serial' => $zone->serial,
            'refresh' => $zone->soa_refresh,
            'retry' => $zone->soa_retry,
            'expire' => $zone->soa_expire,
            'minimum' => $zone->soa_minimum,
        ];
    }

    /**
     * @param  list<array<string, mixed>>  $before
     * @param  list<array<string, mixed>>  $after
     * @return array{added: int, removed: int}
     */
    private function diff(array $before, array $after): array
    {
        // jsonb does not keep key order, so canonicalize before comparing.
        $key = function (array $r): string {
            ksort($r);

            return json_encode($r, JSON_THROW_ON_ERROR);
        };
        $old = array_map($key, $before);
        $new = array_map($key, $after);

        return [
            'added' => count(array_diff($new, $old)),
            'removed' => count(array_diff($old, $new)),
        ];
    }
}
