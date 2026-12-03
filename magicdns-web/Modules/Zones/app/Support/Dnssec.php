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

        $key = match ($algorithm) {
            DnssecAlgorithm::EcdsaP384Sha384 => OpenSsl::newKey(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']),
            DnssecAlgorithm::RsaSha256 => OpenSsl::newKey(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => self::RSA_BITS]),
            default => OpenSsl::newP256Key(),
        };

        return ['public_key' => self::publicKey($key), 'private_key' => OpenSsl::pemToDer(OpenSsl::privatePem($key))];
    }

    /** RSASHA256 keys (the gateway requires ≥ 2048 bits). */
    public const int RSA_BITS = 2048;

    /**
     * DNSKEY public key field: ECDSA x‖y (RFC 6605), RSA exponent length ‖ exponent ‖ modulus (RFC 3110).
     */
    private static function publicKey(\OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key) ?: [];
        if (isset($details['rsa'])) {
            $e = (string) $details['rsa']['e'];
            $n = (string) $details['rsa']['n'];

            return (strlen($e) < 256 ? chr(strlen($e)) : "\0".pack('n', strlen($e))).$e.$n;
        }
        $size = ($details['ec']['curve_name'] ?? '') === 'secp384r1' ? 48 : 32;

        return str_pad((string) $details['ec']['x'], $size, "\0", STR_PAD_LEFT).str_pad((string) $details['ec']['y'], $size, "\0", STR_PAD_LEFT);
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
     * DS digest over owner wire || DNSKEY RDATA, lowercase hex: type 2 (SHA-256) or 4 (SHA-384).
     */
    public static function dsDigest(string $zone, string $rdata, int $digestType = 2): string
    {
        return hash($digestType === 4 ? 'sha384' : 'sha256', self::ownerWire($zone).$rdata);
    }

    /**
     * Presentation form for the registrar: `<zone> IN DS <tag> <alg> <digest type> <DIGEST>`.
     */
    public static function dsRecord(string $zone, DnssecAlgorithm $algorithm, string $publicKey, int $digestType = 2): string
    {
        $rdata = self::rdata(DnssecKeyRole::Ksk, $algorithm, $publicKey);

        return sprintf('%s IN DS %d %d %d %s', $zone, self::keyTag($rdata), $algorithm->value, $digestType, strtoupper(self::dsDigest($zone, $rdata, $digestType)));
    }

    /**
     * DNSKEY in presentation form (`[owner] [ttl] [IN] DNSKEY <flags> <protocol> <alg> <base64…>` or only its RDATA).
     *
     * @return array{flags: int, algorithm: int, public_key: string}|null raw public key
     */
    public static function parseDnskey(string $text): ?array
    {
        $fields = preg_split('/\s+/', trim((string) preg_replace('/^.*\bDNSKEY\s+/i', '', trim($text)))) ?: [];
        if (count($fields) < 4 || ! ctype_digit($fields[0]) || $fields[1] !== '3' || ! ctype_digit($fields[2])) {
            return null;
        }
        $key = base64_decode(implode('', array_slice($fields, 3)), true);

        return $key === false || $key === '' ? null : ['flags' => (int) $fields[0], 'algorithm' => (int) $fields[2], 'public_key' => $key];
    }

    /**
     * RRSIG in presentation form (or only its RDATA) → wire RDATA (RFC 4034 §3.1, signer name canonical).
     *
     * @return array{rdata: string, covered: string, algorithm: int, key_tag: int, signer: string, inception: int, expiration: int}|null
     */
    public static function parseRrsig(string $text): ?array
    {
        $fields = preg_split('/\s+/', trim((string) preg_replace('/^.*\bRRSIG\s+/i', '', trim($text)))) ?: [];
        if (count($fields) < 9) {
            return null;
        }
        [$covered, $algorithm, $labels, $ttl, $expiration, $inception, $tag, $signer] = $fields;
        $types = ['DNSKEY' => 48, 'CDS' => 59, 'CDNSKEY' => 60];
        $time = fn (string $t): ?int => match (true) {
            preg_match('/^\d{14}$/', $t) === 1 => ($d = \DateTimeImmutable::createFromFormat('YmdHis', $t, new \DateTimeZone('UTC'))) !== false ? $d->getTimestamp() : null,
            ctype_digit($t) => (int) $t,
            default => null,
        };
        $exp = $time($expiration);
        $inc = $time($inception);
        $signature = base64_decode(implode('', array_slice($fields, 8)), true);
        if (! isset($types[strtoupper($covered)]) || ! ctype_digit($algorithm) || ! ctype_digit($labels) || ! ctype_digit($ttl)
            || ! ctype_digit($tag) || $exp === null || $inc === null || $signature === false || $signature === '') {
            return null;
        }

        return [
            'rdata' => pack('nCCNNNn', $types[strtoupper($covered)], (int) $algorithm, (int) $labels, (int) $ttl, $exp, $inc, (int) $tag)
                .self::ownerWire($signer).$signature,
            'covered' => strtoupper($covered),
            'algorithm' => (int) $algorithm,
            'key_tag' => (int) $tag,
            'signer' => strtolower(rtrim($signer, '.')).'.',
            'inception' => $inc,
            'expiration' => $exp,
        ];
    }
}
