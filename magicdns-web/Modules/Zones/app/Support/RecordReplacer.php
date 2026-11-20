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
 * RfcRecordValidator. Unchanged records keep their row (and PTR link); changed ones keep comment and PTR link;
 * disabled records are left alone.
 * Callers hold the transaction and the zone lock, and publish afterwards.
 *
 * @phpstan-type Warning array{line: int|null, message: string}
 */
final readonly class RecordReplacer
{
    public function __construct(private RfcRecordValidator $validator, private ReversePtr $reversePtr) {}

    /**
     * @param  list<array{name: string, type: string, content: string, ttl: int, priority: int|null, line?: int|null}>  $records
     *
     * @param-out int $applied records of $records now in the zone (kept or created)
     *
     * @return list<Warning> records skipped (and why), PTRs left alone
     */
    public function replace(Zone $zone, array $records, ?string $actorId = null, int &$applied = 0): array
    {
        // Parked = disabled for the validator's conflict checks, restored when the new set has the same record.
        $parked = $zone->records()->where('disabled', false)->get()->keyBy('id');
        Record::query()->whereKey($parked->keys())->update(['disabled' => true]);
        $index = $parked->mapWithKeys(fn (Record $r): array => [self::key($r->name, $r->type, $r->content, $r->ttl, $r->priority) => $r->id])->all();
        $warnings = [];
        $applied = 0;
        $created = [];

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

            $key = self::key($attributes['name'], $attributes['type'], $attributes['content'], $attributes['ttl'], $attributes['priority']);
            if (isset($index[$key])) {
                Record::query()->whereKey($index[$key])->update(['disabled' => false]);
                $parked->forget($index[$key]);
                unset($index[$key]);
            } else {
                $created[] = Record::query()->create(['zone_id' => $zone->id, ...$attributes]);
            }
            $applied++;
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

        // A changed record (new TTL/priority, then new content at the same name and type) inherits the comment and the
        // PTR link of the row it replaces; exact content matches are paired first.
        $sameRecord = fn (Record $new, Record $old): bool => $old->name === $new->name && $old->type === $new->type;
        $matchers = [
            fn (Record $new, Record $old): bool => $sameRecord($new, $old) && strtolower($old->content) === strtolower($new->content),
            $sameRecord,
        ];
        foreach ($matchers as $matches) {
            foreach ($created as $i => $new) {
                $old = $parked->first(fn (Record $r): bool => $matches($new, $r));
                if ($old === null) {
                    continue;
                }
                unset($created[$i]);
                $parked->forget($old->id);
                if ($old->comment !== null) {
                    $new->forceFill(['comment' => $old->comment])->save();
                }
                if (Record::query()->where('ptr_for_record_id', $old->id)->update(['ptr_for_record_id' => $new->id]) > 0
                    && ($warning = $this->reversePtr->sync($new, $zone, $actorId)) !== null) {
                    $warnings[] = ['line' => null, 'message' => $warning];
                }
                $old->delete();
            }
        }

        foreach ($parked as $old) {
            if (($warning = $this->reversePtr->remove($old, $actorId)) !== null) {
                $warnings[] = ['line' => null, 'message' => $warning];
            }
            $old->delete();
        }

        return $warnings;
    }

    /**
     * Identity of a record for "unchanged" (content compared case-insensitively).
     */
    private static function key(string $name, RecordType $type, string $content, int $ttl, ?int $priority): string
    {
        return serialize([$name, $type->value, strtolower($content), $ttl, $priority]);
    }
}
