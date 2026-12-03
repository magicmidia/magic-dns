<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;
use Modules\Zones\Models\ZoneRevision;
use Modules\Zones\Support\RecordReplacer;

/**
 * Publishes a NEW revision with the records and settings of an older one (docs/14 §2): SOA, destinations and
 * transfer ACL/notify come back; DNSSEC state and TSIG keys stay as they are now. The serial always grows.
 */
final readonly class RollbackZoneAction
{
    public function __construct(private RecordReplacer $replacer, private PublishZoneAction $publish) {}

    public function handle(Zone $zone, int $serial, ?string $actorId = null): ZoneRevision
    {
        return DB::transaction(function () use ($zone, $serial, $actorId): ZoneRevision {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $target = $zone->revisions()->where('serial', $serial)->first();
            if ($target === null) {
                throw ValidationException::withMessages(['serial' => __('Revision :serial not found.', ['serial' => (string) $serial])]);
            }

            $snapshot = $target->snapshot;
            $soa = $snapshot['soa'];
            $attributes = array_filter([
                'soa_primary_ns' => $soa['primary_ns'] ?? null,
                'soa_admin_email' => $soa['admin_email'] ?? null,
                'soa_refresh' => $soa['refresh'] ?? null,
                'soa_retry' => $soa['retry'] ?? null,
                'soa_expire' => $soa['expire'] ?? null,
                'soa_minimum' => $soa['minimum'] ?? null,
            ], fn (mixed $v): bool => $v !== null);

            if (($column = $zone->type->destinationsColumn()) !== null && isset($snapshot['forwarders'])) {
                $attributes[$column] = $snapshot['forwarders'];
            }
            if ($zone->type === ZoneType::Native && is_array($snapshot['transfer'] ?? null)) {
                $attributes['transfer_allow'] = ($snapshot['transfer']['allow_inherited'] ?? false) ? [] : ($snapshot['transfer']['allow'] ?? []);
                $attributes['also_notify'] = $snapshot['transfer']['also_notify'] ?? [];
            }
            $zone->fill($attributes)->save();

            $applied = 0;
            $warnings = $this->replacer->replace($zone, array_map(fn (array $r): array => [
                'name' => (string) $r['name'], 'type' => (string) $r['type'], 'content' => (string) $r['content'],
                'ttl' => (int) $r['ttl'], 'priority' => isset($r['priority']) ? (int) $r['priority'] : null,
            ], $snapshot['records']), $actorId, $applied);

            // A faithful rollback or none: e.g. an ALIAS of the old revision in a zone signed since then. (A PTR the
            // actor may not touch in a reverse zone is only a warning, not a skipped record.)
            if ($applied !== count($snapshot['records'])) {
                throw ValidationException::withMessages(['serial' => array_column($warnings, 'message')]);
            }

            return $this->publish->handle($zone, $actorId);
        });
    }
}
