<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\ReversePtr;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * Validates (RFC), saves the record and publishes a new zone revision in one transaction (docs/02 §3.2).
 * A/AAAA may carry their PTR along (docs/14 §3); a missing reverse zone is a warning, never an error.
 */
final readonly class UpsertRecordAction
{
    public function __construct(
        private RfcRecordValidator $validator,
        private PublishZoneAction $publish,
        private ReversePtr $reversePtr,
    ) {}

    /**
     * @param  list<string>  $warnings
     *
     * @param-out list<string> $warnings
     */
    public function handle(Zone $zone, RecordData $data, ?Record $record = null, ?string $actorId = null, array &$warnings = []): Record
    {
        return DB::transaction(function () use ($zone, $data, $record, $actorId, &$warnings): Record {
            // Lock the zone first so concurrent edits cannot both pass the CNAME-exclusivity check.
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            if ($zone->type->destinationsColumn() !== null) {
                throw ValidationException::withMessages(['type' => __('Forward and stub zones have no records.')]);
            }
            $attributes = $this->validator->validate($zone, $data, $record);

            $record ??= new Record(['zone_id' => $zone->id]);
            $record->fill([...$attributes, 'disabled' => $data->disabled, 'comment' => $data->comment])->save();

            $this->publish->handle($zone, $actorId);

            // The PTR lives in another zone: ReversePtr checks the actor may manage it, else it only warns.
            $linked = $record->ptrRecord()->exists();
            $warning = match (true) {
                $linked && ($data->ptr === false || ! $record->type->isAddress()) => $this->reversePtr->remove($record, $actorId),
                $data->disabled => $linked ? $this->reversePtr->disable($record, $actorId) : null,
                $record->type->isAddress() && ($data->ptr ?? $linked) => $this->reversePtr->sync($record, $zone, $actorId),
                default => null,
            };
            if ($warning !== null) {
                $warnings[] = $warning;
            }

            return $record;
        });
    }
}
