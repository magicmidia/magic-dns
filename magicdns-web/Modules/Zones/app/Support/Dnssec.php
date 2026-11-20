<?php

declare(strict_types=1);

namespace Modules\Zones\Support;

use Modules\Core\Support\OpenSsl;
use Modules\Zones\Enums\DnssecAlgorithm;
use Modules\Zones\Enums\DnssecKeyRole;

/**
 * DNSKEY/DS arithmetic the Control Plane needs (RFC 4034): key material, key tag and the DS shown to the registrar.
 * Signing itself happens in the gateway (docs/12 §2.2).
 */
final class Dnssec
{
    /**
     * @return array{public_key: string, private_key: string} raw public key (P-256 x‖y | Ed25519 32 bytes) and the
     *                                                        clear private key (PKCS#8 DER | 32-byte seed)
     */
    public static function generate(DnssecAlgorithm $algorithm): array
    {
        if ($algorithm === DnssecAlgorithm::Ed25519) {
            $seed = random_bytes(SODIUM_CRYPTO_SIGN_SEEDBYTES);

            return ['public_key' => sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($seed)), 'private_key' => $seed];
        }

        $key = OpenSsl::newP256Key();

        return ['public_key' => OpenSsl::p256Point($key), 'private_key' => OpenSsl::pemToDer(OpenSsl::privatePem($key))];
    }

    /**
     * DNSKEY RDATA: flags | protocol 3 | algorithm | public key.
     */
    public static function rdata(DnssecKeyRole $role, DnssecAlgorithm $algorithm, string $publicKey): string
    {
        return pack('nCC', $role->flags(), 3, $algorithm->value).$publicKey;
    }

    /**
     * RFC 4034 Appendix B.
     */
    public static function keyTag(string $rdata): int
    {
        $ac = 0;
        for ($i = 0, $n = strlen($rdata); $i < $n; $i++) {
            $ac += ($i & 1) === 1 ? ord($rdata[$i]) : ord($rdata[$i]) << 8;
        }
        $ac += ($ac >> 16) & 0xFFFF;

        return $ac & 0xFFFF;
    }

    /**
     * Canonical (lowercase) owner name in wire format.
     */
    public static function ownerWire(string $name): string
    {
        $wire = '';
        foreach (array_filter(explode('.', strtolower(rtrim($name, '.'))), fn (string $l): bool => $l !== '') as $label) {
            $wire .= chr(strlen($label)).$label;
        }

        return $wire."\0";
    }

    /**
     * DS digest type 2 (SHA-256) over owner wire || DNSKEY RDATA, lowercase hex.
     */
    public static function dsDigest(string $zone, string $rdata): string
    {
        return hash('sha256', self::ownerWire($zone).$rdata);
    }

    /**
     * Presentation form for the registrar: `<zone> IN DS <tag> <alg> 2 <DIGEST>`.
     */
    public static function dsRecord(string $zone, DnssecAlgorithm $algorithm, string $publicKey): string
    {
        $rdata = self::rdata(DnssecKeyRole::Ksk, $algorithm, $publicKey);

        return sprintf('%s IN DS %d %d 2 %s', $zone, self::keyTag($rdata), $algorithm->value, strtoupper(self::dsDigest($zone, $rdata)));
    }
}
