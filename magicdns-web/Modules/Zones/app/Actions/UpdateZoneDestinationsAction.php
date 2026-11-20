<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Models\Zone;
use Modules\Zones\Validators\DestinationValidator;

/**
 * Replaces the forwarders (forward) or masters (stub) of a zone and publishes a new revision (docs/09).
 */
final readonly class UpdateZoneDestinationsAction
{
    public function __construct(
        private DestinationValidator $validator,
        private PublishZoneAction $publish,
    ) {}

    public function handle(Zone $zone, mixed $destinations, ?string $actorId = null): Zone
    {
        $column = $zone->type->destinationsColumn();
        if ($column === null) {
            throw ValidationException::withMessages(['forwarders' => __('This zone type has no destinations.')]);
        }

        $valid = $this->validator->validate($zone->type, $destinations, $column);

        return DB::transaction(function () use ($zone, $column, $valid, $actorId): Zone {
            $zone->fill([$column => $valid])->save();
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
