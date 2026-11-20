<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Modules\Drivers\Support\DriverException;
use SensitiveParameter;

/**
 * TSIG (RFC 8945) over raw DNS messages. net_dns2 2.0.8 verifies answers by re-encoding the parsed packet, which never
 * matches BIND's name compression, so signing and verification here work on the exact bytes on the wire.
 * Multi-message answers (AXFR over TCP): every message is checked; after the first one the MAC covers the prior MAC,
 * the message and only the timers (§5.3.1).
 */
final class Tsig
{
    private const int FUDGE = 300;

    private const int TYPE_TSIG = 250;

    private const int CLASS_ANY = 255;

    /** @var array<string, string> TSIG algorithm name → hash_hmac algorithm */
    private const array ALGORITHMS = ['hmac-sha256' => 'sha256', 'hmac-sha512' => 'sha512'];

    /**
     * @param  string  $secret  raw key bytes
     */
    public function __construct(
        private readonly string $keyName,
        #[SensitiveParameter] private readonly string $secret,
        private readonly string $algorithm = 'hmac-sha256',
    ) {
        if (! isset(self::ALGORITHMS[$algorithm])) {
            throw new DriverException(__('Unsupported TSIG algorithm :algorithm.', ['algorithm' => $algorithm]), retryable: false);
        }
    }

    /**
     * Appends the TSIG RR to an unsigned message (ARCOUNT + 1).
     *
     * @return array{0: string, 1: string} signed message and its MAC (needed to verify the answer)
     */
    public function sign(string $message, ?int $time = null): array
    {
        $time ??= time();
        $mac = $this->hmac($message.$this->variables($time, 0, ''));
        $rdata = self::name($this->algorithm).self::time48($time).pack('nn', self::FUDGE, strlen($mac)).$mac
            .substr($message, 0, 2).pack('nn', 0, 0);
        $rr = self::name($this->keyName).pack('nnNn', self::TYPE_TSIG, self::CLASS_ANY, 0, strlen($rdata)).$rdata;

        return [self::withArcount($message, 1).$rr, $mac];
    }

    /**
     * Checks the TSIG of one answer message and returns its MAC (the prior MAC of the next message).
     *
     * @param  bool  $first  first message of the answer (full variables) or a following one (timers only)
     *
     * @throws DriverException missing/invalid signature, TSIG error or clock skew
     */
    public function verify(string $message, string $priorMac, bool $first = true): string
    {
        $start = self::lastRecordOffset($message);
        $tsig = $start === null ? null : self::parse($message, $start);
        if ($tsig === null) {
            throw new DriverException(__('The DNS answer is not signed with TSIG.'), retryable: false);
        }
        if ($tsig['error'] !== 0) {
            throw new DriverException(__('The server rejected the TSIG key (error :code: check the key name, secret and algorithm).', ['code' => (string) $tsig['error']]), retryable: false);
        }
        if (abs(time() - $tsig['time']) > $tsig['fudge']) {
            throw new DriverException(__('TSIG time check failed: the clocks of MagicDNS and the server differ.'));
        }

        // The message as signed: without the TSIG RR, ARCOUNT - 1, original ID.
        $unsigned = pack('n', $tsig['original_id']).substr(self::withArcount(substr($message, 0, $start), -1), 2);
        $prior = pack('n', strlen($priorMac)).$priorMac;
        $tail = $first ? $this->variables($tsig['time'], $tsig['error'], $tsig['other'], $tsig['fudge']) : self::time48($tsig['time']).pack('n', $tsig['fudge']);

        if (! hash_equals($this->hmac($prior.$unsigned.$tail), $tsig['mac'])) {
            throw new DriverException(__('The TSIG signature of the DNS answer is invalid.'), retryable: false);
        }

        return $tsig['mac'];
    }

    /**
     * Uncompressed wire form of a domain name, lowercase (canonical).
     */
    public static function name(string $name): string
    {
        $out = '';
        foreach (explode('.', rtrim(strtolower($name), '.')) as $label) {
            if ($label !== '') {
                $out .= chr(strlen($label)).$label;
            }
        }

        return $out."\0";
    }

    /**
     * TSIG variables (RFC 8945 §4.3.3); $fudge is the signer's value (ours when signing, the received one when verifying).
     */
    private function variables(int $time, int $error, string $other, int $fudge = self::FUDGE): string
    {
        return self::name($this->keyName).pack('nN', self::CLASS_ANY, 0).self::name($this->algorithm)
            .self::time48($time).pack('nnn', $fudge, $error, strlen($other)).$other;
    }

    private function hmac(string $data): string
    {
        return hash_hmac(self::ALGORITHMS[$this->algorithm], $data, $this->secret, true);
    }

    private static function time48(int $time): string
    {
        return pack('nN', ($time >> 32) & 0xFFFF, $time & 0xFFFFFFFF);
    }

    private static function withArcount(string $message, int $delta): string
    {
        $arcount = (unpack('n', substr($message, 10, 2))[1] ?? 0) + $delta;

        return substr($message, 0, 10).pack('n', $arcount).substr($message, 12);
    }

    /**
     * Offset of the last resource record of the message (the TSIG RR is always last), or null if malformed.
     */
    private static function lastRecordOffset(string $message): ?int
    {
        if (strlen($message) < 12) {
            return null;
        }
        $counts = unpack('nqd/nan/nns/nar', substr($message, 4, 8)) ?: [];
        $offset = 12;
        for ($i = 0; $i < ($counts['qd'] ?? 0); $i++) {
            $offset = self::skipName($message, $offset) + 4;
        }

        $last = null;
        $records = ($counts['an'] ?? 0) + ($counts['ns'] ?? 0) + ($counts['ar'] ?? 0);
        for ($i = 0; $i < $records; $i++) {
            $last = $offset;
            $offset = self::skipName($message, $offset) + 8;
            $offset += 2 + (unpack('n', substr($message, $offset, 2) ?: "\0\0")[1] ?? 0);
            if ($offset > strlen($message)) {
                return null;
            }
        }

        return $last;
    }

    private static function skipName(string $message, int $offset): int
    {
        while ($offset < strlen($message)) {
            $length = ord($message[$offset]);
            if ($length === 0) {
                return $offset + 1;
            }
            if (($length & 0xC0) === 0xC0) {
                return $offset + 2;
            }
            $offset += 1 + $length;
        }

        return $offset;
    }

    /**
     * @return array{time: int, fudge: int, mac: string, original_id: int, error: int, other: string}|null
     */
    private static function parse(string $message, int $start): ?array
    {
        $offset = self::skipName($message, $start);
        $fixed = unpack('ntype/nclass/Nttl/nlength', substr($message, $offset, 10)) ?: [];
        if (($fixed['type'] ?? 0) !== self::TYPE_TSIG) {
            return null;
        }
        $rdata = substr($message, $offset + 10, (int) $fixed['length']);
        $pos = self::skipName($rdata, 0); // algorithm name, never compressed
        $head = unpack('nhigh/Nlow/nfudge/nmacsize', substr($rdata, $pos, 10)) ?: [];
        $mac = substr($rdata, $pos + 10, (int) ($head['macsize'] ?? 0));
        $tail = unpack('nid/nerror/nother', substr($rdata, $pos + 10 + strlen($mac), 6)) ?: [];

        return [
            'time' => ((int) ($head['high'] ?? 0) << 32) | (int) ($head['low'] ?? 0),
            'fudge' => (int) ($head['fudge'] ?? 0),
            'mac' => $mac,
            'original_id' => (int) ($tail['id'] ?? 0),
            'error' => (int) ($tail['error'] ?? 0),
            'other' => substr($rdata, $pos + 16 + strlen($mac), (int) ($tail['other'] ?? 0)),
        ];
    }
}
