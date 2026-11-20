<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Data\SoaData;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\DomainName;

final readonly class UpdateZoneSoaAction
{
    public function __construct(private PublishZoneAction $publish) {}

    public function handle(Zone $zone, SoaData $data, ?string $actorId = null): Zone
    {
        if ($zone->type->destinationsColumn() !== null) {
            throw ValidationException::withMessages(['soa_primary_ns' => __('Forward and stub zones have no editable SOA.')]);
        }

        $primaryNs = DomainName::absolute($data->soa_primary_ns);
        if ($primaryNs === null) {
            throw ValidationException::withMessages(['soa_primary_ns' => __('Invalid primary name server.')]);
        }

        return DB::transaction(function () use ($zone, $data, $primaryNs, $actorId): Zone {
            $zone->fill([...$data->toArray(), 'soa_primary_ns' => $primaryNs])->save();
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
