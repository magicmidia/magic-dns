<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use App\Models\User;
use Illuminate\Support\Facades\Gate;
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
     * Creates or updates the linked PTR; returns a warning (nothing changed) when no reverse zone takes it, the actor
     * may not manage records there (ZonePolicy::manageRecords) or another PTR already answers for the address.
     */
    public function sync(Record $record, Zone $zone, ?string $actorId): ?string
    {
        $owner = self::reverseName($record->content);
        $reverse = $owner === null ? null : $this->coveringZone($zone->view_id, $owner);
        $linked = $record->ptrRecord()->first();

        if ($linked !== null && ($reverse === null || $linked->zone_id !== $reverse->id || $linked->name !== $owner)) {
            if (($warning = $this->delete($linked, $actorId)) !== null) {
                return $warning;
            }
            $linked = null;
        }

        if ($reverse === null) {
            return __('No reverse zone in this view covers :ip; PTR not created.', ['ip' => $record->content]);
        }
        if (! $this->allowed($reverse, $actorId)) {
            return self::denied($reverse);
        }

        // An existing unlinked PTR at that owner is taken over only when it already names this record.
        $ptr = $linked ?? Record::query()->where('zone_id', $reverse->id)->where('name', $owner)
            ->where('type', RecordType::PTR)->whereNull('ptr_for_record_id')->orderBy('created_at')->first();
        if ($linked === null && $ptr !== null && $ptr->content !== $record->name) {
            return __('A PTR for :ip already exists (:target); not changed.', ['ip' => $record->content, 'target' => $ptr->content]);
        }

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
     * A disabled A/AAAA keeps its PTR linked but disabled (re-enabling it brings the PTR back).
     */
    public function disable(Record $record, ?string $actorId): ?string
    {
        $linked = $record->ptrRecord()->first();
        if ($linked === null || $linked->disabled) {
            return null;
        }
        $reverse = $linked->zone;
        if (! $this->allowed($reverse, $actorId)) {
            return self::denied($reverse);
        }
        $linked->forceFill(['disabled' => true])->save();
        $this->publish->handle($reverse, $actorId);

        return null;
    }

    /**
     * Deletes the PTR created for $record, if any, and republishes its reverse zone; a warning when not allowed.
     */
    public function remove(Record $record, ?string $actorId): ?string
    {
        $linked = $record->ptrRecord()->first();

        return $linked === null ? null : $this->delete($linked, $actorId);
    }

    /**
     * Before $zone is deleted: removes the PTRs its A/AAAA created in other zones (one revision per reverse zone).
     * Where the actor may not manage the reverse zone the PTRs stay, unlinked by the FK, with a warning.
     *
     * @return list<string> warnings
     */
    public function removeForZone(Zone $zone, ?string $actorId): array
    {
        $warnings = [];
        $ptrs = Record::query()->whereIn('ptr_for_record_id', $zone->records()->select('id'))
            ->where('zone_id', '<>', $zone->id)->with('zone')->get();

        foreach ($ptrs->groupBy('zone_id') as $group) {
            $reverse = $group->first()->zone;
            if (! $this->allowed($reverse, $actorId)) {
                $warnings[] = self::denied($reverse);

                continue;
            }
            $group->each(fn (Record $ptr) => $ptr->delete());
            $this->publish->handle($reverse, $actorId);
        }

        return $warnings;
    }

    private function delete(Record $ptr, ?string $actorId): ?string
    {
        $zone = $ptr->zone;
        if (! $this->allowed($zone, $actorId)) {
            return self::denied($zone);
        }
        $ptr->delete();
        $this->publish->handle($zone, $actorId);

        return null;
    }

    /**
     * The reverse zone is another zone: its records need their own permission. No actor = internal call.
     */
    private function allowed(Zone $reverse, ?string $actorId): bool
    {
        if ($actorId === null) {
            return true;
        }
        $user = User::query()->find($actorId);

        return $user !== null && Gate::forUser($user)->allows('manageRecords', $reverse);
    }

    private static function denied(Zone $reverse): string
    {
        return __('You cannot manage records of the reverse zone :zone; its PTR was not changed.', ['zone' => $reverse->name]);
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
