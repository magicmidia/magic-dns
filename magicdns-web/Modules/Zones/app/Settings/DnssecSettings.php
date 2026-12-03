<?php

declare(strict_types=1);

namespace Modules\Zones\Settings;

use Spatie\LaravelSettings\Settings;

/**
 * DNSSEC defaults (docs/16 C35, M-CFG-DNSSEC): applied to zones when they are signed; per-zone columns go to the
 * gateway through gw_v1_zone_dnssec_policy. Validation on resolvers lives in the node config `recursion` section.
 */
class DnssecSettings extends Settings
{
    /** 13 | 14 | 15 | 8 */
    public int $algorithm;

    /** ksk_zsk | csk */
    public string $key_model;

    /** nsec | nsec3 | nsec3_optout */
    public string $denial;

    public int $nsec3_iterations;

    /** DS digest shown and sent to the registry: 2 (SHA-256) | 4 (SHA-384). */
    public int $ds_digest;

    public int $signature_validity_days;

    public int $resign_before_days;

    public int $dnskey_ttl;

    public int $zsk_rotation_days;

    public int $ksk_rotation_days;

    /** pre_publish | double_signature */
    public string $zsk_method;

    /** double_ds | double_signature */
    public string $ksk_method;

    public bool $auto_rotate;

    public bool $publish_cds;

    /** Before retiring a KSK, the new DS must be visible at the parent. */
    public bool $wait_for_ds;

    /** New zones are born signed. */
    public bool $sign_new_zones;

    /** database | pkcs11 | offline — storage of the KSK of newly signed zones. */
    public string $key_storage;

    public static function group(): string
    {
        return 'dnssec';
    }
}
