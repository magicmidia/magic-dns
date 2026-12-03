<?php

declare(strict_types=1);

namespace Modules\Zones\Actions;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\DnssecKeyRole;
use Modules\Zones\Enums\DnssecKeyState;
use Modules\Zones\Models\DnssecKey;
use Modules\Zones\Models\Zone;
use Modules\Zones\Support\Dnssec;
use Modules\Zones\Support\DnssecPolicy;

/**
 * DNSSEC policy and keys of one zone (docs/16 C35): policy change, "rotate now", KSKs kept outside the database
 * (HSM label or offline) and the RRSIGs an offline KSK made over the DNSKEY RRset. Every change publishes a revision
 * so the gateway re-signs.
 */
final readonly class ManageDnssecKeysAction
{
    public function __construct(private PublishZoneAction $publish, private RollKskAction $rollKsk, private MaintainDnssecKeysAction $maintain) {}

    /**
     * @param  array<string, mixed>  $policy  validated with DnssecPolicy::rules('sometimes')
     */
    public function policy(Zone $zone, array $policy, ?string $actorId = null): Zone
    {
        return DB::transaction(function () use ($zone, $policy, $actorId): Zone {
            $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
            $attributes = DnssecPolicy::attributes($policy);
            DnssecPolicy::guardSigned($zone, $attributes);
            $zone->fill($attributes);
            if ($zone->isDirty()) {
                $zone->save();
                if ($zone->dnssec_enabled) {
                    $this->publish->handle($zone, $actorId);
                }
            }

            return $zone->refresh();
        });
    }

    /**
     * "Rotate now": a new ZSK by DnssecSettings::zsk_method (MaintainDnssecKeysAction finishes the rollover) or a
     * second KSK (double signature; confirmed by hand or by MaintainDnssecKeysAction once the DS changed at the parent).
     */
    public function rotate(Zone $zone, DnssecKeyRole $role, ?string $actorId = null): void
    {
        if ($role === DnssecKeyRole::Ksk) {
            if ($zone->dnssec_key_storage !== 'database') {
                throw ValidationException::withMessages(['role' => __('Import the new KSK: it is not kept by MagicDNS.')]);
            }
            $this->rollKsk->start($zone, $actorId);

            return;
        }

        DB::transaction(function () use ($zone, $actorId): void {
            $zone = $this->signed($zone);
            if ($zone->dnssec_key_model === 'csk') {
                throw ValidationException::withMessages(['role' => __('A CSK zone has no ZSK; rotate the KSK.')]);
            }
            if ($zone->liveDnssecKeys()->where('role', DnssecKeyRole::Zsk)->where('state', DnssecKeyState::Published)->whereNull('inactive_at')->exists()) {
                throw ValidationException::withMessages(['role' => __('A ZSK rollover is already in progress.')]);
            }
            $active = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Zsk)->where('state', DnssecKeyState::Active)->whereNull('inactive_at')->first();
            $this->maintain->startZskRollover($zone, $active);
            $this->publish->handle($zone, $actorId);
            activity()->performedOn($zone)->log('dnssec zsk rollover started');
        });
    }

    /**
     * KSK (or CSK) kept in an HSM (`pkcs11`, private_key = CKA_LABEL for the gateway) or offline. It becomes active;
     * with another active KSK this is a rollover confirmed by RollKskAction::confirm.
     */
    public function importKsk(Zone $zone, string $storage, string $dnskey, ?string $label, ?string $actorId = null): DnssecKey
    {
        $parsed = Dnssec::parseDnskey($dnskey) ?? throw ValidationException::withMessages(['dnskey' => __('Invalid DNSKEY.')]);

        return DB::transaction(function () use ($zone, $storage, $parsed, $label, $actorId): DnssecKey {
            $zone = $this->signed($zone);
            $errors = array_filter([
                'storage' => $storage !== $zone->dnssec_key_storage ? __('The zone keeps its KSK in :storage.', ['storage' => $zone->dnssec_key_storage]) : null,
                'dnskey' => match (true) {
                    $parsed['flags'] !== DnssecKeyRole::Ksk->flags() => __('The key must have flags 257 (KSK).'),
                    $parsed['algorithm'] !== $zone->dnssec_algorithm->value => __('The key must use the zone algorithm (:alg).', ['alg' => (string) $zone->dnssec_algorithm->value]),
                    default => null,
                },
                'label' => $storage === 'pkcs11' && trim((string) $label) === '' ? __('Give the key label (CKA_LABEL) in the HSM.') : null,
            ]);
            if ($errors !== []) {
                throw ValidationException::withMessages($errors);
            }

            $rdata = Dnssec::rdata(DnssecKeyRole::Ksk, $zone->dnssec_algorithm, $parsed['public_key']);
            $key = DnssecKey::query()->create([
                'id' => strtolower((string) Str::ulid()),
                'zone_id' => $zone->id,
                'role' => DnssecKeyRole::Ksk,
                'algorithm' => $zone->dnssec_algorithm,
                'key_tag' => Dnssec::keyTag($rdata),
                'public_key' => base64_encode($parsed['public_key']),
                // Gateway contract: pkcs11 = plain CKA_LABEL, offline = nothing.
                'private_key' => $storage === 'pkcs11' ? trim((string) $label) : '',
                'storage' => $storage,
                'state' => DnssecKeyState::Active,
                'published_at' => now(),
                'activated_at' => now(),
            ]);
            $this->publish->handle($zone, $actorId);
            activity()->performedOn($zone)->withProperties(['key_tag' => $key->key_tag, 'storage' => $storage])->log('dnssec ksk imported');

            return $key;
        });
    }

    /**
     * RRSIG over the DNSKEY RRset made by the offline KSK (presentation form). Expired imports are dropped.
     */
    public function importSignature(Zone $zone, string $rrsig, ?string $actorId = null): void
    {
        $parsed = Dnssec::parseRrsig($rrsig) ?? throw ValidationException::withMessages(['rrsig' => __('Invalid RRSIG.')]);

        DB::transaction(function () use ($zone, $parsed, $actorId): void {
            $zone = $this->signed($zone);
            $offline = $zone->liveDnssecKeys()->where('role', DnssecKeyRole::Ksk)->where('storage', 'offline')->where('key_tag', $parsed['key_tag'])->exists();
            $error = match (true) {
                $parsed['covered'] !== 'DNSKEY' && $parsed['covered'] !== 'CDS' && $parsed['covered'] !== 'CDNSKEY' => __('The RRSIG must cover DNSKEY, CDS or CDNSKEY.'),
                $parsed['signer'] !== $zone->name => __('The signer must be :zone.', ['zone' => $zone->name]),
                ! $offline => __('No offline KSK of the zone has key tag :tag.', ['tag' => (string) $parsed['key_tag']]),
                $parsed['expiration'] <= now()->getTimestamp() => __('The signature has already expired.'),
                default => null,
            };
            if ($error !== null) {
                throw ValidationException::withMessages(['rrsig' => $error]);
            }

            DB::table('dnssec_offline_signatures')->where('zone_id', $zone->id)->where('expires_at', '<', now())->delete();
            DB::table('dnssec_offline_signatures')->insert([
                'id' => strtolower((string) Str::ulid()), 'zone_id' => $zone->id, 'key_tag' => $parsed['key_tag'],
                'rrsig' => base64_encode($parsed['rdata']),
                'inception_at' => now()->setTimestamp($parsed['inception']), 'expires_at' => now()->setTimestamp($parsed['expiration']),
                'created_at' => now(),
            ]);
            $this->publish->handle($zone, $actorId);
            activity()->performedOn($zone)->withProperties(['key_tag' => $parsed['key_tag'], 'covered' => $parsed['covered']])->log('dnssec offline signature imported');
        });
    }

    private function signed(Zone $zone): Zone
    {
        $zone = Zone::query()->lockForUpdate()->findOrFail($zone->id);
        if (! $zone->dnssec_enabled) {
            throw ValidationException::withMessages(['dnssec' => __('DNSSEC is not enabled for this zone.')]);
        }

        return $zone;
    }
}
