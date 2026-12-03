<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use OpenSSLAsymmetricKey;
use RuntimeException;

/**
 * ext-openssl helpers that need an openssl.cnf (Windows PHP builds often lack a readable one).
 */
final class OpenSsl
{
    /**
     * Runs $fn with the path of a temporary minimal config; $extra is appended (e.g. a CSR extensions section).
     *
     * @template T
     *
     * @param  callable(string): T  $fn
     * @return T
     */
    public static function withConfig(callable $fn, string $extra = ''): mixed
    {
        $config = (string) tempnam(sys_get_temp_dir(), 'magicdns-ssl');
        file_put_contents($config, "[req]\ndistinguished_name=dn\n[dn]\n".$extra);
        try {
            return $fn($config);
        } finally {
            @unlink($config);
        }
    }

    public static function newP256Key(): OpenSSLAsymmetricKey
    {
        return self::newKey(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    }

    /**
     * New key from openssl_pkey_new options (P-384: `curve_name` secp384r1; RSA: `private_key_bits`).
     *
     * @param  array<string, mixed>  $options
     */
    public static function newKey(array $options): OpenSSLAsymmetricKey
    {
        return self::withConfig(function (string $config) use ($options): OpenSSLAsymmetricKey {
            $key = openssl_pkey_new(['config' => $config, ...$options]);

            return $key ?: throw new RuntimeException('Could not generate a key: '.openssl_error_string());
        });
    }

    /**
     * PKCS#8 PEM (`BEGIN PRIVATE KEY`).
     */
    public static function privatePem(OpenSSLAsymmetricKey $key): string
    {
        return self::withConfig(function (string $config) use ($key): string {
            if (! openssl_pkey_export($key, $pem, null, ['config' => $config]) || ! str_contains((string) $pem, 'BEGIN PRIVATE KEY')) {
                throw new RuntimeException('Could not export the private key as PKCS#8.');
            }

            return (string) $pem;
        });
    }

    /**
     * Body of the first PEM block, decoded.
     */
    public static function pemToDer(string $pem): string
    {
        if (preg_match('/-----BEGIN [A-Z ]+-----(.+?)-----END [A-Z ]+-----/s', $pem, $m) !== 1) {
            throw new RuntimeException('Not a PEM block.');
        }

        return (string) base64_decode((string) preg_replace('/\s+/', '', $m[1]), true);
    }

    /**
     * Uncompressed P-256 public point x‖y (32 + 32 bytes).
     */
    public static function p256Point(OpenSSLAsymmetricKey $key): string
    {
        $ec = openssl_pkey_get_details($key)['ec'] ?? null;
        if (! is_array($ec) || ($ec['curve_name'] ?? '') !== 'prime256v1') {
            throw new RuntimeException('Not a P-256 key.');
        }

        return str_pad((string) $ec['x'], 32, "\0", STR_PAD_LEFT).str_pad((string) $ec['y'], 32, "\0", STR_PAD_LEFT);
    }

    /**
     * DER ECDSA-Sig-Value (SEQUENCE {r, s}) → fixed-size r‖s (32 + 32 bytes), as JWS ES256 and DNSSEC alg 13 expect.
     */
    public static function ecdsaDerToRaw(string $der): string
    {
        $offset = 2 + (ord($der[1]) & 0x80 ? ord($der[1]) & 0x7F : 0);
        $raw = '';
        for ($i = 0; $i < 2; $i++) {
            $length = ord($der[$offset + 1]);
            $int = ltrim(substr($der, $offset + 2, $length), "\0");
            $raw .= str_pad($int, 32, "\0", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $raw;
    }
}
