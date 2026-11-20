<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Actions\PublishZoneAction;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * "Create PTR" of an A/AAAA (docs/14 §3): the PTR lives in the most specific reverse zone of the same view that
 * covers the address and stays linked (`ptr_for_record_id`) so editing or deleting the A/AAAA follows it.
 * Callers hold the transaction.
 */
final readonly class ReversePtr
{
    public function __construct(private RfcRecordValidator $validator, private PublishZoneAction $publish) {}

    /**
     * `192.0.2.1` → `1.2.0.192.in-addr.arpa.`, IPv6 → nibble form under `ip6.arpa.`; null when not an address.
     */
    public static function reverseName(string $ip): ?string
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        return strlen($packed) === 4
            ? implode('.', array_reverse(array_map(ord(...), str_split($packed)))).'.in-addr.arpa.'
            : implode('.', array_reverse(str_split(bin2hex($packed)))).'.ip6.arpa.';
    }

    /**
     * Creates or updates the linked PTR; returns a warning (nothing changed) when no reverse zone takes it.
     */
    public function sync(Record $record, Zone $zone, ?string $actorId): ?string
    {
        $owner = self::reverseName($record->content);
        $reverse = $owner === null ? null : $this->coveringZone($zone->view_id, $owner);
        $linked = $record->ptrRecord()->first();

        if ($linked !== null && ($reverse === null || $linked->zone_id !== $reverse->id || $linked->name !== $owner)) {
            $this->delete($linked, $actorId);
            $linked = null;
        }

        if ($reverse === null) {
            return __('No reverse zone in this view covers :ip; PTR not created.', ['ip' => $record->content]);
        }

        // An existing unlinked PTR at that owner is taken over ("create or update").
        $ptr = $linked ?? Record::query()->where('zone_id', $reverse->id)->where('name', $owner)
            ->where('type', RecordType::PTR)->whereNull('ptr_for_record_id')->orderBy('created_at')->first();

        try {
            $attributes = $this->validator->validate($reverse, new RecordData(
                type: RecordType::PTR, name: $owner, content: $record->name, ttl: $record->ttl,
            ), $ptr);
        } catch (ValidationException $e) {
            return __('PTR not created: :error', ['error' => (string) collect($e->errors())->flatten()->first()]);
        }

        $ptr ??= new Record(['zone_id' => $reverse->id]);
        $ptr->fill([...$attributes, 'disabled' => false, 'ptr_for_record_id' => $record->id]);
        if ($ptr->exists && ! $ptr->isDirty()) {
            return null;
        }
        $ptr->save();
        $this->publish->handle($reverse, $actorId);

        return null;
    }

    /**
     * Deletes the PTR created for $record, if any, and republishes its reverse zone.
     */
    public function remove(Record $record, ?string $actorId): void
    {
        $linked = $record->ptrRecord()->first();
        if ($linked !== null) {
            $this->delete($linked, $actorId);
        }
    }

    private function delete(Record $ptr, ?string $actorId): void
    {
        $zone = $ptr->zone;
        $ptr->delete();
        $this->publish->handle($zone, $actorId);
    }

    /**
     * Most specific native `*.arpa.` zone of the view containing $owner.
     */
    private function coveringZone(string $viewId, string $owner): ?Zone
    {
        return Zone::query()->where('view_id', $viewId)->where('type', ZoneType::Native)
            ->where(fn ($q) => $q->where('name', 'like', '%.in-addr.arpa.')->orWhere('name', 'like', '%.ip6.arpa.'))
            ->get()
            ->filter(fn (Zone $z): bool => $owner === $z->name || str_ends_with($owner, '.'.$z->name))
            ->sortByDesc(fn (Zone $z): int => strlen($z->name))
            ->first();
    }
}
