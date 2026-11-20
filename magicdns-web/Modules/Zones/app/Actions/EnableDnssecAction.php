<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecDenial;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Enums\RecordType;
use Modules\Zones\Enums\ZoneType;
use Modules\Zones\Models\Zone;

/**
 * Turns signing on (fresh active KSK + ZSK) or changes the denial mode of a signed zone, then publishes (docs/12 §2.1).
 * An algorithm change needs disable + enable (no algorithm rollover).
 */
final readonly class EnableDnssecAction
{
    public function __construct(private GenerateDnssecKeyAction $generate, private PublishZoneAction $publish) {}

    public function handle(Zone $zone, DnssecAlgorithm $algorithm, DnssecDenial $denial, ?string $actorId = null): Zone
    {
        if ($zone->type !== ZoneType::Native) {
            throw ValidationException::withMessages(['dnssec' => __('Only native zones can be signed.')]);
        }
        if ($zone->dnssec_enabled && $zone->dnssec_algorithm !== $algorithm) {
            throw ValidationException::withMessages(['algorithm' => __('Disable DNSSEC before changing the algorithm.')]);
        }

        return DB::transaction(function () use ($zone, $algorithm, $denial, $actorId): Zone {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            // The node cannot sign the A/AAAA it synthesizes for an ALIAS (docs/14 §3). Under the zone lock, as record
            // writes take it too, so an ALIAS cannot slip in between the check and the signing.
            if ($zone->records()->where('type', RecordType::ALIAS)->exists()) {
                throw ValidationException::withMessages(['dnssec' => __('Remove the ALIAS records before enabling DNSSEC.')]);
            }

            if (! $zone->dnssec_enabled) {
                $zone->fill(['dnssec_algorithm' => $algorithm])->save();
                $zone->dnssecKeys()->where('state', '!=', DnssecKeyState::Retired)
                    ->update(['state' => DnssecKeyState::Retired, 'retired_at' => now()]);
                $this->generate->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::Active);
                $this->generate->handle($zone, DnssecKeyRole::Zsk, DnssecKeyState::Active);
            }

            $zone->fill(['dnssec_enabled' => true, 'dnssec_denial' => $denial])->save();
            $this->publish->handle($zone, $actorId);

            return $zone->refresh();
        });
    }
}
