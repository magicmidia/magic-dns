<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\RecordData;
use Modules\Zones\Models\Record;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\RfcRecordValidator;

/**
 * Validates (RFC), saves the record and publishes a new zone revision in one transaction (docs/02 §3.2).
 */
final readonly class UpsertRecordAction
{
    public function __construct(
        private RfcRecordValidator $validator,
        private PublishZoneAction $publish,
    ) {}

    public function handle(Zone $zone, RecordData $data, ?Record $record = null, ?string $actorId = null): Record
    {
        return DB::transaction(function () use ($zone, $data, $record, $actorId): Record {
            // Lock the zone first so concurrent edits cannot both pass the CNAME-exclusivity check.
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            if ($zone->type->destinationsColumn() !== null) {
                throw ValidationException::withMessages(['type' => __('Forward and stub zones have no records.')]);
            }
            $attributes = $this->validator->validate($zone, $data, $record);

            $record ??= new Record(['zone_id' => $zone->id]);
            $record->fill([...$attributes, 'disabled' => $data->disabled, 'comment' => $data->comment])->save();

            $this->publish->handle($zone, $actorId);

            return $record;
        });
    }
}
