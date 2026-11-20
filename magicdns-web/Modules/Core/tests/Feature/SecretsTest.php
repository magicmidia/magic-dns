<?php

declare(strict_types=1);

use Modules\Core\Support\Secrets;

it('round-trips in the v1 envelope (nonce 12 || ct || tag 16)', function () {
    $value = Secrets::encrypt('top secret', 'tsig:01ABC');
    $raw = base64_decode(substr($value, 3), true);

    expect($value)->toStartWith('v1:')
        ->and(strlen($raw))->toBe(12 + strlen('top secret') + 16)
        ->and(Secrets::decrypt($value, 'tsig:01ABC'))->toBe('top secret')
        ->and(Secrets::encrypt('top secret', 'tsig:01ABC'))->not->toBe($value);
});

it('decrypts a value produced by a plain AES-256-GCM implementation', function () {
    $key = random_bytes(32);
    config(['services.magicdns_secrets.key' => base64_encode($key)]);
    $nonce = random_bytes(12);
    $tag = '';
    $ct = openssl_encrypt('seed', 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, 'dnssec:k1', 16);

    expect(Secrets::decrypt('v1:'.base64_encode($nonce.$ct.$tag), 'dnssec:k1'))->toBe('seed');
});

it('refuses a value moved to another row (AAD mismatch) or a bad key', function () {
    $value = Secrets::encrypt('x', 'tls:01A');

    expect(fn () => Secrets::decrypt($value, 'tls:01B'))->toThrow(RuntimeException::class)
        ->and(fn () => Secrets::decrypt('v1:'.base64_encode('short'), 'tls:01A'))->toThrow(RuntimeException::class);

    config(['services.magicdns_secrets.key' => 'not-base64-32-bytes']);
    expect(fn () => Secrets::encrypt('x', 'tls:01A'))->toThrow(RuntimeException::class, 'MAGICDNS_SECRETS_KEY');
});
