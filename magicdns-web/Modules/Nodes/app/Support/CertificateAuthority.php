<?php

declare(strict_types=1);

namespace Modules\Nodes\Support;

use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;
use InvalidArgumentException;
use Modules\Core\Support\Dialect;
use Modules\Nodes\Models\CertificateAuthority as CaRecord;
use OpenSSLAsymmetricKey;
use RuntimeException;

/**
 * Internal CA (EC P-256, 10 years) for node and gateway certificates (docs/07 §1).
 * Created lazily on first use; the private key is stored encrypted with APP_KEY.
 */
final class CertificateAuthority
{
    private const string COMMON_NAME = 'MagicDNS Internal CA';

    private const string ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';

    private const array EXTENDED_KEY_USAGES = [
        'serverAuth' => '1.3.6.1.5.5.7.3.1',
        'clientAuth' => '1.3.6.1.5.5.7.3.2',
    ];

    public function certificatePem(): string
    {
        return $this->record()->certificate_pem;
    }

    /**
     * Issues a leaf certificate for the CSR's key. The CSR subject and extensions are ignored:
     * identity (CN, SANs, usages) is decided here.
     *
     * @param  list<string>  $dnsNames
     * @param  list<string>  $ipAddresses
     * @param  list<'serverAuth'|'clientAuth'>  $extendedKeyUsage
     *
     * @throws ValidationException when the CSR is malformed or its signature does not verify
     */
    public function signCsr(string $csrPem, string $commonName, array $dnsNames, array $ipAddresses, int $days, array $extendedKeyUsage): string
    {
        $spki = $this->verifiedCsrPublicKey($csrPem);

        $altNames = array_merge(
            array_map(fn (string $dns): string => Der::tlv(0x82, $dns), $dnsNames),
            array_map(fn (string $ip): string => Der::tlv(0x87, inet_pton($ip) ?: throw new InvalidArgumentException("Invalid IP {$ip}.")), $ipAddresses),
        );

        return DB::transaction(function () use ($spki, $commonName, $altNames, $days, $extendedKeyUsage): string {
            $ca = CaRecord::query()->lockForUpdate()->findOrFail($this->record()->id);
            $serial = $ca->next_serial;
            $ca->update(['next_serial' => $serial + 1]);

            $caKey = openssl_pkey_get_private($ca->private_key_encrypted) ?: throw new RuntimeException('Unreadable CA key.');
            $caSpki = Der::fromPem((string) openssl_pkey_get_details($caKey)['key']);

            $extensions = [
                $this->extension('2.5.29.19', Der::sequence(), critical: true),
                $this->extension('2.5.29.15', Der::bitString("\x80", 7), critical: true), // digitalSignature
                $this->extension('2.5.29.37', Der::sequence(...array_map(
                    fn (string $usage): string => Der::oid(self::EXTENDED_KEY_USAGES[$usage]),
                    $extendedKeyUsage,
                ))),
                $this->extension('2.5.29.14', Der::octetString($this->keyId($spki))),
                $this->extension('2.5.29.35', Der::sequence(Der::tlv(0x80, $this->keyId($caSpki)))),
            ];
            if ($altNames !== []) {
                $extensions[] = $this->extension('2.5.29.17', Der::sequence(...$altNames));
            }

            return $this->issue($serial, $this->name(self::COMMON_NAME), $this->name($commonName), $spki, $days, $extensions, $caKey);
        });
    }

    private function record(): CaRecord
    {
        return CaRecord::query()->first() ?? DB::transaction(function (): CaRecord {
            // shortcut: only PostgreSQL serializes a concurrent first-time CA creation; MySQL/SQLite rely on the first
            // request creating it alone, upgrade if multi-writer setups appear there.
            if (Dialect::isPgsql()) {
                DB::select("SELECT pg_advisory_xact_lock(hashtext('magicdns_internal_ca'))");
            }

            return CaRecord::query()->first() ?? $this->create();
        });
    }

    private function create(): CaRecord
    {
        // Windows PHP builds often lack a readable openssl.cnf, which key generation requires.
        $config = (string) tempnam(sys_get_temp_dir(), 'magicdns-ca');
        file_put_contents($config, "[req]\ndistinguished_name=dn\n[dn]\n");
        try {
            $options = ['config' => $config, 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
            $key = openssl_pkey_new($options);
            if ($key === false || ! openssl_pkey_export($key, $keyPem, null, ['config' => $config])) {
                throw new RuntimeException('Could not generate the CA key: '.openssl_error_string());
            }
        } finally {
            @unlink($config);
        }
        $spki = Der::fromPem((string) openssl_pkey_get_details($key)['key']);
        $name = $this->name(self::COMMON_NAME);

        $certificate = $this->issue(1, $name, $name, $spki, 3650, [
            $this->extension('2.5.29.19', Der::sequence(Der::boolean(true)), critical: true),
            $this->extension('2.5.29.15', Der::bitString("\x06", 1), critical: true), // keyCertSign, cRLSign
            $this->extension('2.5.29.14', Der::octetString($this->keyId($spki))),
        ], $key);

        return CaRecord::query()->create([
            'certificate_pem' => $certificate,
            'private_key_encrypted' => $keyPem,
            'next_serial' => 2,
        ]);
    }

    /**
     * @param  list<string>  $extensions
     */
    private function issue(int $serial, string $issuer, string $subject, string $spki, int $days, array $extensions, OpenSSLAsymmetricKey $signer): string
    {
        $algorithm = Der::sequence(Der::oid(self::ECDSA_WITH_SHA256));
        $tbs = Der::sequence(
            Der::tlv(0xA0, Der::integer(2)), // v3
            Der::integer($serial),
            $algorithm,
            $issuer,
            Der::sequence(Der::time(now()->subMinutes(5)), Der::time(now()->addDays($days))),
            $subject,
            $spki,
            Der::tlv(0xA3, Der::sequence(...$extensions)),
        );

        if (! openssl_sign($tbs, $signature, $signer, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Could not sign the certificate: '.openssl_error_string());
        }

        return Der::toPem(Der::sequence($tbs, $algorithm, Der::bitString($signature)), 'CERTIFICATE');
    }

    /**
     * Proves the requester holds the private key and returns its SubjectPublicKeyInfo (DER).
     * Only SHA-256 signatures (ECDSA or RSA) are accepted.
     */
    private function verifiedCsrPublicKey(string $csrPem): string
    {
        try {
            $csr = Der::read(Der::fromPem($csrPem));
            $info = Der::read($csr['content']);
            $algorithm = Der::read($csr['content'], $info['next']);
            $signature = Der::read($csr['content'], $algorithm['next']);
            $publicKey = openssl_csr_get_public_key($csrPem);

            if ($signature['tag'] !== 0x03 || $publicKey === false
                || openssl_verify($info['raw'], substr($signature['content'], 1), $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
                throw new InvalidArgumentException('Signature mismatch.');
            }

            return Der::fromPem((string) openssl_pkey_get_details($publicKey)['key']);
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages(['csr_pem' => __('Invalid certificate signing request.')]);
        }
    }

    private function extension(string $oid, string $value, bool $critical = false): string
    {
        return Der::sequence(Der::oid($oid).($critical ? Der::boolean(true) : '').Der::octetString($value));
    }

    private function name(string $commonName): string
    {
        return Der::sequence(Der::set(Der::sequence(Der::oid('2.5.4.3'), Der::utf8($commonName))));
    }

    /**
     * RFC 5280 §4.2.1.2 method 1: SHA-1 of the subjectPublicKey bits.
     */
    private function keyId(string $spki): string
    {
        $content = Der::read($spki)['content'];
        $bits = Der::read($content, Der::read($content)['next'])['content'];

        return sha1(substr($bits, 1), true);
    }
}
