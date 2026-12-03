<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Str;
use Modules\Core\Support\Secrets;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\Dnssec;

/**
 * New key of the zone's algorithm; the private key goes into the KEK envelope bound to the row id.
 */
final class GenerateDnssecKeyAction
{
    /**
     * Keys of a zone being signed (docs/16 C35): KSK only with `database` storage (pkcs11/offline KSKs are imported),
     * ZSK unless the key model is CSK (the KSK signs everything).
     */
    public function initial(Zone $zone): void
    {
        if ($zone->dnssec_key_storage === 'database') {
            $this->handle($zone, DnssecKeyRole::Ksk, DnssecKeyState::Active);
        }
        if ($zone->dnssec_key_model !== 'csk') {
            $this->handle($zone, DnssecKeyRole::Zsk, DnssecKeyState::Active);
        }
    }

    public function handle(Zone $zone, DnssecKeyRole $role, DnssecKeyState $state): DnssecKey
    {
        $id = strtolower((string) Str::ulid());
        $material = Dnssec::generate($zone->dnssec_algorithm);

        return DnssecKey::query()->create([
            'id' => $id,
            'zone_id' => $zone->id,
            'role' => $role,
            'algorithm' => $zone->dnssec_algorithm,
            'key_tag' => Dnssec::keyTag(Dnssec::rdata($role, $zone->dnssec_algorithm, $material['public_key'])),
            'public_key' => base64_encode($material['public_key']),
            'private_key' => Secrets::encrypt($material['private_key'], 'dnssec:'.$id),
            'state' => $state,
            'published_at' => now(),
            'activated_at' => $state === DnssecKeyState::Active ? now() : null,
        ]);
    }
}
