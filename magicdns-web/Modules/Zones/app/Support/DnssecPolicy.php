<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Models\Zone;
use Modules\Zones\Settings\DnssecSettings;

/**
 * Per-zone DNSSEC policy (docs/16 C35): zone columns read by the gateway through gw_v1_zone_dnssec_policy.
 * `key_storage` applies to the KSK (or CSK): `pkcs11` and `offline` keys are imported, never generated here.
 */
final class DnssecPolicy
{
    public const array KEY_MODELS = ['ksk_zsk', 'csk'];

    public const array DENIALS = ['nsec', 'nsec3', 'nsec3_optout'];

    public const array STORAGES = ['database', 'pkcs11', 'offline'];

    /**
     * Zone attributes from the DnssecSettings defaults (new zones).
     *
     * @return array<string, mixed>
     */
    public static function defaults(): array
    {
        $s = app(DnssecSettings::class);

        return self::attributes([
            'algorithm' => $s->algorithm, 'key_model' => $s->key_model, 'denial' => $s->denial,
            'nsec3_iterations' => $s->nsec3_iterations, 'signature_validity_days' => $s->signature_validity_days,
            'resign_before_days' => $s->resign_before_days, 'dnskey_ttl' => $s->dnskey_ttl,
            'publish_cds' => $s->publish_cds, 'key_storage' => $s->key_storage,
        ]);
    }

    /**
     * Shared rules of the settings screen and the zone policy route (same ranges the gateway clamps to).
     *
     * @return array<string, mixed>
     */
    public static function rules(string $presence = 'required'): array
    {
        return [
            'algorithm' => [$presence, 'integer', Rule::enum(DnssecAlgorithm::class)],
            'key_model' => [$presence, Rule::in(self::KEY_MODELS)],
            'denial' => [$presence, Rule::in(self::DENIALS)],
            'nsec3_iterations' => [$presence, 'integer', 'between:0,500'],
            'signature_validity_days' => [$presence, 'integer', 'between:1,365'],
            'resign_before_days' => [$presence, 'integer', 'between:0,364', 'lt:signature_validity_days'],
            'dnskey_ttl' => [$presence, 'integer', 'between:0,604800'],
            'publish_cds' => [$presence, 'boolean'],
            'key_storage' => [$presence, Rule::in(self::STORAGES)],
        ];
    }

    /**
     * Policy input (keys of rules()) → zone columns.
     *
     * @param  array<string, mixed>  $policy
     * @return array<string, mixed>
     */
    public static function attributes(array $policy): array
    {
        $map = [
            'algorithm' => 'dnssec_algorithm', 'key_model' => 'dnssec_key_model', 'nsec3_iterations' => 'dnssec_nsec3_iterations',
            'signature_validity_days' => 'dnssec_signature_validity_days', 'resign_before_days' => 'dnssec_resign_before_days',
            'dnskey_ttl' => 'dnssec_dnskey_ttl', 'publish_cds' => 'dnssec_publish_cds', 'key_storage' => 'dnssec_key_storage',
        ];
        $out = [];
        foreach ($map as $key => $column) {
            if (array_key_exists($key, $policy)) {
                $out[$column] = match ($key) {
                    'publish_cds' => (bool) $policy[$key],
                    'key_model', 'key_storage' => (string) $policy[$key],
                    default => (int) $policy[$key],
                };
            }
        }
        if (array_key_exists('denial', $policy)) {
            $out['dnssec_denial'] = $policy['denial'] === 'nsec' ? 'nsec' : 'nsec3';
            $out['dnssec_nsec3_optout'] = $policy['denial'] === 'nsec3_optout';
        }

        return $out;
    }

    /**
     * Policy of a zone in the shape of rules() (props and API).
     *
     * @return array<string, mixed>
     */
    public static function of(Zone $zone): array
    {
        return [
            'algorithm' => $zone->dnssec_algorithm->value,
            'key_model' => $zone->dnssec_key_model,
            'denial' => $zone->dnssec_denial->value === 'nsec3' && $zone->dnssec_nsec3_optout ? 'nsec3_optout' : $zone->dnssec_denial->value,
            'nsec3_iterations' => $zone->dnssec_nsec3_iterations,
            'signature_validity_days' => $zone->dnssec_signature_validity_days,
            'resign_before_days' => $zone->dnssec_resign_before_days,
            'dnskey_ttl' => $zone->dnssec_dnskey_ttl,
            'publish_cds' => $zone->dnssec_publish_cds,
            'key_storage' => $zone->dnssec_key_storage,
        ];
    }

    /**
     * Key model, algorithm and storage need fresh keys: only while unsigned (disable, change, enable).
     *
     * @param  array<string, mixed>  $attributes  from attributes()
     *
     * @throws ValidationException
     */
    public static function guardSigned(Zone $zone, array $attributes): void
    {
        if (! $zone->dnssec_enabled) {
            return;
        }
        foreach (['dnssec_algorithm' => 'algorithm', 'dnssec_key_model' => 'key_model', 'dnssec_key_storage' => 'key_storage'] as $column => $field) {
            $current = $column === 'dnssec_algorithm' ? $zone->dnssec_algorithm->value : $zone->getAttribute($column);
            if (array_key_exists($column, $attributes) && $attributes[$column] !== $current) {
                throw ValidationException::withMessages([$field => __('Disable DNSSEC before changing the algorithm, key model or key storage.')]);
            }
        }
    }
}
