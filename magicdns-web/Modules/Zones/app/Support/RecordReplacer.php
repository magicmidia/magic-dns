<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * Makes the zone's enabled records equal to a given set (import and rollback, docs/14 §2 and §4), each one through
 * RfcRecordValidator. Unchanged records keep their row (and PTR link); disabled records are left alone.
 * Callers hold the transaction and the zone lock, and publish afterwards.
 *
 * @phpstan-type Warning array{line: int|null, message: string}
 */
final readonly class RecordReplacer
{
    public function __construct(private RfcRecordValidator $validator, private ReversePtr $reversePtr) {}

    /**
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null, line?: int|null}>  $records
     * @return list<Warning> records skipped (and why)
     */
    public function replace(Zone $zone, array $records, ?string $actorId = null): array
    {
        // Parked = disabled for the validator's conflict checks, restored when the new set has the same record.
        $parked = $zone->records()->where('disabled', false)->get()->keyBy('id');
        Record::query()->whereKey($parked->keys())->update(['disabled' => true]);
        $warnings = [];

        foreach ($records as $record) {
            $line = $record['line'] ?? null;
            $label = "{$record['name']} {$record['type']} ".Str::limit($record['content'], 60);
            $type = RecordType::tryFrom(strtoupper($record['type']));
            if ($type === null) {
                $warnings[] = ['line' => $line, 'message' => __(':record: type not supported, skipped.', ['record' => $label])];

                continue;
            }

            try {
                $attributes = $this->validator->validate($zone, new RecordData(
                    type: $type, name: $record['name'], content: $record['content'], ttl: $record['ttl'], priority: $record['priority'],
                ));
            } catch (ValidationException $e) {
                $warnings[] = ['line' => $line, 'message' => __(':record: :error', ['record' => $label, 'error' => (string) collect($e->errors())->flatten()->first()])];

                continue;
            }

            $same = $parked->first(fn (Record $r): bool => $r->name === $attributes['name'] && $r->type === $attributes['type']
                && strcasecmp($r->content, $attributes['content']) === 0 && $r->ttl === $attributes['ttl'] && $r->priority === $attributes['priority']);
            if ($same !== null) {
                Record::query()->whereKey($same->id)->update(['disabled' => false]);
                $parked->forget($same->id);
            } else {
                Record::query()->create(['zone_id' => $zone->id, ...$attributes]);
            }
        }

        // A zone without apex NS stops resolving: keep the current ones when the new set has none.
        $hasApexNs = fn (): bool => $zone->records()->where('disabled', false)->where('name', $zone->name)->where('type', RecordType::NS)->exists();
        if ($zone->type->destinationsColumn() === null && ! $hasApexNs()) {
            $apexNs = $parked->filter(fn (Record $r): bool => $r->name === $zone->name && $r->type === RecordType::NS);
            Record::query()->whereKey($apexNs->keys())->update(['disabled' => false]);
            $parked = $parked->diffKeys($apexNs);
            if ($apexNs->isNotEmpty()) {
                $warnings[] = ['line' => null, 'message' => __('No NS at the zone apex: the current ones were kept.')];
            }
        }

        foreach ($parked as $old) {
            $this->reversePtr->remove($old, $actorId);
            $old->delete();
        }

        return $warnings;
    }
}
