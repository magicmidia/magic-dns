<?php

declare(strict_types=1);

namespace Modules\Core\Support;

use RuntimeException;

/**
 * KEK envelope shared with magic-dns-gateway (docs/12 §1): `v1:` + base64(nonce(12) || ciphertext || tag(16)),
 * AES-256-GCM, AAD = purpose + row id (`dnssec:<id>`, `tsig:<id>`, `tls:<id>`) so a value cannot move between rows.
 */
final class Secrets
{
    private const PREFIX = 'v1:';

    private const CIPHER = 'aes-256-gcm';

    public static function encrypt(string $plain, string $aad): string
    {
        $nonce = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plain, self::CIPHER, self::key(), OPENSSL_RAW_DATA, $nonce, $tag, $aad, 16);
        if ($ciphertext === false) {
            throw new RuntimeException('AES-256-GCM encryption failed.');
        }

        return self::PREFIX.base64_encode($nonce.$ciphertext.$tag);
    }

    /**
     * @throws RuntimeException on a malformed value, wrong key or AAD mismatch
     */
    public static function decrypt(string $value, string $aad): string
    {
        $raw = str_starts_with($value, self::PREFIX) ? base64_decode(substr($value, strlen(self::PREFIX)), true) : false;
        if ($raw === false || strlen($raw) < 28) {
            throw new RuntimeException('Malformed encrypted secret.');
        }

        $plain = openssl_decrypt(substr($raw, 12, -16), self::CIPHER, self::key(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16), $aad);
        if ($plain === false) {
            throw new RuntimeException('Secret decryption failed (wrong MAGICDNS_SECRETS_KEY or row).');
        }

        return $plain;
    }

    private static function key(): string
    {
        $key = base64_decode((string) config('services.magicdns_secrets.key'), true);
        if ($key === false || strlen($key) !== 32) {
            throw new RuntimeException('MAGICDNS_SECRETS_KEY must be 32 random bytes in base64 (php -r "echo base64_encode(random_bytes(32));").');
        }

        return $key;
    }
}
