<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\Zone;

/**
 * Manual KSK rollover (docs/12 §2.1, double signature): `start` adds a second active KSK (the DNSKEY RRset is signed
 * by both and the UI shows the new DS); `confirm`, once the registrar has the new DS, retires the older KSK(s).
 */
final readonly class RollKskAction
{
    public function __construct(private GenerateDnssecKeyAction $generate, private PublishZoneAction $publish) {}

    public function start(Zone $zone, ?string $actorId = null): void
    {
        DB::transaction(function () use ($zone, $actorId): void {
            $zone = $this->lockSigned($zone);
            if ($this->activeKsks($zone) > 1 || $zone->dnssecKeys()->where('state', DnssecKeyState::DsOnly)->exists()) {
                throw ValidationException::withMessages(['dnssec' => __('A KSK rollover is already in progress.')]);
            }
            $this->generate->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::Active);
            $this->publish->handle($zone, $actorId);
            // Key rows are not audited models: record the rollover on the zone.
            activity()->performedOn($zone)->log('dnssec ksk rollover started');
        });
    }

    public function confirm(Zone $zone, ?string $actorId = null): void
    {
        DB::transaction(function () use ($zone, $actorId): void {
            $zone = $this->lockSigned($zone);
            if ($this->activeKsks($zone) < 2) {
                throw ValidationException::withMessages(['dnssec' => __('There is no KSK rollover to confirm.')]);
            }
            $newest = (string) $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Ksk)->reorder()->orderByDesc('created_at')->orderByDesc('id')->value('id');
            $zone->dnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('state', '!=', DnssecKeyState::Retired)->whereKeyNot($newest)
                ->update(['state' => DnssecKeyState::Retired, 'inactive_at' => now(), 'retired_at' => now()]);
            $this->publish->handle($zone, $actorId);
            activity()->performedOn($zone)->log('dnssec ksk rollover confirmed');
        });
    }

    private function lockSigned(Zone $zone): Zone
    {
        $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
        if (! $zone->dnssec_enabled) {
            throw ValidationException::withMessages(['dnssec' => __('DNSSEC is not enabled for this zone.')]);
        }

        return $zone;
    }

    private function activeKsks(Zone $zone): int
    {
        return $zone->dnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('state', DnssecKeyState::Active)->count();
    }
}
