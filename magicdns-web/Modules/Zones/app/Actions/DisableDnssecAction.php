<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\Zone;

/**
 * Retires every key and publishes the unsigned zone. Remove the DS at the registrar first, or resolvers fail (bogus).
 */
final readonly class DisableDnssecAction
{
    public function __construct(private PublishZoneAction $publish) {}

    public function handle(Zone $zone, ?string $actorId = null): Zone
    {
        return DB::transaction(function () use ($zone, $actorId): Zone {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $zone->dnssecKeys()->where('state', '!=', DnssecKeyState::Retired)
                ->update(['state' => DnssecKeyState::Retired, 'retired_at' => now()]);
            $zone->fill(['dnssec_enabled' => false])->save();
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
