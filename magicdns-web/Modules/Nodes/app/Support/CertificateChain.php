<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;

/**
 * PEM chain checks for node TLS certificates: parse, order (each cert signed by the next), key match, names, expiry.
 */
final class CertificateChain
{
    /**
     * @return array{chain: string, domains: list<string>, not_after: Carbon} normalized chain (leaf first)
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    public static function inspect(string $chainPem, OpenSSLAsymmetricKey $key): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $chainPem, $m);
        $pems = $m[0];
        $certs = array_map(fn (string $pem) => openssl_x509_read($pem), $pems);
        if ($pems === [] || in_array(false, $certs, true)) {
            throw new InvalidArgumentException(__('Invalid PEM certificate chain.'));
        }

        for ($i = 1, $n = count($certs); $i < $n; $i++) {
            $issuerKey = openssl_pkey_get_public($certs[$i]);
            if ($issuerKey === false || openssl_x509_verify($certs[$i - 1], $issuerKey) !== 1) {
                throw new InvalidArgumentException(__('Certificate :n is not signed by the next one: put the leaf first, then its issuers.', ['n' => $i]));
            }
        }

        if (! openssl_x509_check_private_key($certs[0], $key)) {
            throw new InvalidArgumentException(__('The private key does not match the certificate.'));
        }
        // Nodes refuse RSA below 2048 bits (docs/12 §7): reject it here, where the operator sees it.
        $details = openssl_pkey_get_details($key);
        if (is_array($details) && ($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA && (int) ($details['bits'] ?? 0) < 2048) {
            throw new InvalidArgumentException(__('RSA keys must have at least 2048 bits.'));
        }

        $info = (array) openssl_x509_parse($certs[0]);
        $notAfter = self::notAfter($info);
        if ($notAfter->isPast()) {
            throw new InvalidArgumentException(__('The certificate has expired.'));
        }

        return ['chain' => implode("\n", $pems)."\n", 'domains' => self::domains($info), 'not_after' => $notAfter];
    }

    /**
     * `validTo` (ASN.1 UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ`) parsed directly:
     * `validTo_time_t` comes out negative for far-future dates (year 4096 → -7201), which read as expired.
     *
     * @param  array<string, mixed>  $info  openssl_x509_parse() output
     */
    private static function notAfter(array $info): Carbon
    {
        $raw = (string) ($info['validTo'] ?? '');
        if (strlen($raw) === 13) {
            $raw = ((int) substr($raw, 0, 2) >= 50 ? '19' : '20').$raw; // RFC 5280 §4.1.2.5.1
        }
        $parsed = strlen($raw) === 15 ? DateTimeImmutable::createFromFormat('YmdHis\Z', $raw, new DateTimeZone('UTC')) : false;

        return $parsed !== false ? Carbon::instance($parsed) : Carbon::createFromTimestampUTC((int) ($info['validTo_time_t'] ?? 0));
    }

    /**
     * DNS names of the SAN extension, or the CN when there is none.
     *
     * @param  array<string, mixed>  $info  openssl_x509_parse() output
     * @return list<string>
     */
    private static function domains(array $info): array
    {
        $san = (string) ($info['extensions']['subjectAltName'] ?? '');
        preg_match_all('/DNS:([^,\s]+)/', $san, $m);
        $names = $m[1] !== [] ? $m[1] : array_filter([(string) ($info['subject']['CN'] ?? '')]);

        return array_values(array_unique(array_map(strtolower(...), $names)));
    }
}
