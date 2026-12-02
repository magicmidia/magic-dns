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
 */
final class PublishZoneAction
{
    /**
     * @param  list<string>  $removedClusters  clusters that stopped receiving the zone (UpdateZoneClustersAction)
     */
    public function handle(Zone $zone, ?string $actorId = null, array $removedClusters = []): ZoneRevision
    {
        return DB::transaction(function () use ($zone, $actorId, $removedClusters): ZoneRevision {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);

            $zone->serial = $zone->nextSerial();
            $zone->save();

            $previous = $zone->revisions()->latest('serial')->first();
            $snapshot = $this->snapshot($zone);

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
            ->map(fn (Record $r): array => [
                'name' => $r->name,
                'type' => $r->type->value,
                'content' => $r->content,
                'ttl' => $r->ttl,
                'priority' => $r->priority,
            ])->values()->all();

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
     * docs/12: `dnssec` on every zone (signing is native-only); `transfer` on native zones; `tsig_key` on slave zones.
     * TSIG keys travel by name; the gateway resolves them through gw_v1_tsig_keys.
     *
     * @return array{dnssec: array<string, mixed>, transfer?: array<string, mixed>, tsig_key?: string|null}
     */
    private function security(Zone $zone): array
    {
        $native = $zone->type === ZoneType::Native;
        $keyName = fn (?string $id): ?string => $id === null ? null : TsigKey::query()->whereKey($id)->value('name');

        return [
            'dnssec' => [
                'enabled' => $native && $zone->dnssec_enabled,
                'algorithm' => $zone->dnssec_algorithm->value,
                'denial' => $zone->dnssec_denial->value,
            ],
            ...match ($zone->type) {
                ZoneType::Native, ZoneType::Catalog => ['transfer' => [
                    'allow' => $zone->transfer_allow,
                    'also_notify' => $zone->also_notify,
                    'tsig_key' => $keyName($zone->transfer_tsig_key_id),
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
