<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Validation\ValidationException;
use Modules\Zones\Models\EppRegistry;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\Epp\EppClient;
use Modules\Zones\Support\Epp\EppException;
use Modules\Zones\Support\Epp\EppTransport;

/**
 * Sends the zone's current DS set to its registry by EPP (docs/16 C35, decision 8-6): every DS at the registry is
 * replaced by the DS of the active KSKs (digest of DnssecSettings::ds_digest). The registry is the one whose suffix
 * covers the zone (EppRegistry::forZone).
 */
final class SubmitDsAction
{
    /**
     * @return list<string> DS sent
     *
     * @throws ValidationException unsigned zone, no registry or EPP refusal
     */
    public function handle(Zone $zone, ?string $actorId = null): array
    {
        $ds = $zone->dsRecords();
        if ($ds === []) {
            throw ValidationException::withMessages(['dnssec' => __('The zone has no active KSK to send.')]);
        }
        $registry = EppRegistry::forZone($zone->name)
            ?? throw ValidationException::withMessages(['registry' => __('No EPP registry serves :zone.', ['zone' => $zone->name])]);

        try {
            /** @var EppTransport $transport */
            $transport = app()->makeWith(EppTransport::class, ['host' => $registry->host, 'port' => $registry->port]);
            $client = new EppClient($transport);
            try {
                $client->login($registry->username, $registry->password);
                $client->replaceDs($zone->name, $ds);
            } finally {
                $client->logout();
            }
        } catch (EppException $e) {
            $registry->fill(['last_error' => mb_substr($e->getMessage(), 0, 500)])->save();

            throw ValidationException::withMessages(['registry' => $e->getMessage()]);
        }

        $registry->fill(['last_used_at' => now(), 'last_error' => null])->save();
        $zone->forceFill(['ds_submitted_at' => now()])->save();
        activity()->performedOn($zone)->causedBy($actorId)->withProperties(['registry' => $registry->name, 'ds' => $ds])->log('dnssec ds submitted');

        return $ds;
    }
}
