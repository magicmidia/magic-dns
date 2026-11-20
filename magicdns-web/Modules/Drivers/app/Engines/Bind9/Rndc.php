<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Modules\Drivers\Support\DriverException;
use SensitiveParameter;

/**
 * BIND control channel (rndc, TCP 953) in PHP: ISCCC messages signed with HMAC-SHA256 (`_auth.hsha`).
 * Wire: u32 length, u32 version 1, then a table of entries `u8 keylen, key, u8 type, u32 len, value` (binary 0x01,
 * table 0x02). The HMAC covers everything after `_auth`; it is base64 with padding, NUL-filled to 88 bytes, after the
 * algorithm byte (163). The first message of a connection only gets a `_nonce`; the command goes in the second.
 */
final class Rndc
{
    private const int ALG_HMAC_SHA256 = 163;

    private const int TYPE_BINARY = 0x01;

    private const int TYPE_TABLE = 0x02;

    /** Control-channel answers are small (status, errors); anything bigger is refused before it is read. */
    private const int MAX_RESPONSE_BYTES = 1024 * 1024;

    /** Same tolerance as named's control channel (isccc CLOCKSKEW). */
    private const int CLOCK_SKEW = 300;

    private int $serial;

    public function __construct(
        private readonly string $host,
        private readonly int $port,
        #[SensitiveParameter] private readonly string $secret,
        private readonly int $timeout = 5,
    ) {
        $this->serial = random_int(1, 2 ** 31);
    }

    /**
     * Runs one command (`status`, `reload`, `reconfig`, `flush`, `flushname x.test`, `retransfer x.test`…).
     *
     * @return string the command output (`_data.text`)
     *
     * @throws DriverException connection/auth failure or a command error
     */
    public function command(string $command): string
    {
        $errno = 0;
        $error = '';
        $socket = @stream_socket_client("tcp://{$this->host}:{$this->port}", $errno, $error, $this->timeout);
        if ($socket === false) {
            throw new DriverException(__('RNDC connection failed: :error', ['error' => $error]));
        }
        stream_set_timeout($socket, $this->timeout);

        try {
            $nonce = $this->exchange($socket, ['type' => 'null'])['_ctrl']['_nonce'] ?? null;
            if (! is_string($nonce) || $nonce === '') {
                throw new DriverException(__('RNDC answer failed the replay check (check the clock).'), retryable: false);
            }
            $answer = $this->exchange($socket, ['type' => $command], $nonce)['_data'] ?? [];
        } finally {
            fclose($socket);
        }

        $answer = is_array($answer) ? $answer : [];
        $result = $answer['result'] ?? '0';
        if ($result !== '0') {
            $reason = is_string($answer['err'] ?? null) ? $answer['err'] : (is_string($result) ? $result : '');

            throw new DriverException(__('RNDC :command failed: :error', ['command' => strtok($command, ' '), 'error' => $reason]), retryable: false);
        }

        return is_string($answer['text'] ?? null) ? $answer['text'] : '';
    }

    /**
     * Signed request with this `_ctrl` and `_data`, length prefix included.
     *
     * @param  array<string, string>  $ctrl
     * @param  array<string, string>  $data
     */
    public static function message(array $ctrl, array $data, #[SensitiveParameter] string $secret): string
    {
        $signed = self::table(['_ctrl' => $ctrl, '_data' => $data]);
        $body = pack('N', 1).self::auth($signed, $secret).$signed;

        return pack('N', strlen($body)).$body;
    }

    /**
     * Response body (after the length prefix) → table; the HMAC must match.
     *
     * @return array<string, mixed>
     *
     * @throws DriverException
     */
    public static function parse(string $body, #[SensitiveParameter] string $secret): array
    {
        $offset = 4; // version
        $authEnd = self::skipEntry($body, $offset);
        if (substr($body, 4, 6) !== "\x05_auth" || ! hash_equals(self::auth(substr($body, $authEnd), $secret), substr($body, 4, $authEnd - 4))) {
            throw new DriverException(__('RNDC answer has an invalid signature (wrong key?).'), retryable: false);
        }

        return self::decode($body, $authEnd, strlen($body));
    }

    /**
     * @param  resource  $socket
     * @param  array<string, string>  $data
     * @return array<string, mixed>
     */
    private function exchange($socket, array $data, ?string $nonce = null): array
    {
        $now = time();
        $ctrl = ['_ser' => (string) ++$this->serial, '_tim' => (string) $now, '_exp' => (string) ($now + 60)];
        if ($nonce !== null) {
            $ctrl['_nonce'] = $nonce;
        }

        fwrite($socket, self::message($ctrl, $data, $this->secret));
        $length = (int) (unpack('N', self::read($socket, 4))[1] ?? 0);
        if ($length > self::MAX_RESPONSE_BYTES) {
            throw new DriverException(__('RNDC answer is too large.'), retryable: false);
        }

        $reply = self::parse(self::read($socket, $length), $this->secret);
        self::verifyReply($reply, $ctrl['_ser'], $nonce, time());

        return $reply;
    }

    /**
     * Anti-replay (BIND isccc): a reply (`_rpl` 1) to our serial, inside its `_tim`/`_exp` window (with clock skew)
     * and, after the handshake, carrying the nonce this connection received.
     *
     * @param  array<string, mixed>  $reply
     *
     * @throws DriverException
     */
    public static function verifyReply(array $reply, string $serial, ?string $nonce, int $now): void
    {
        $ctrl = is_array($reply['_ctrl'] ?? null) ? $reply['_ctrl'] : [];
        $tim = $ctrl['_tim'] ?? null;
        $exp = $ctrl['_exp'] ?? null;

        $valid = ($ctrl['_rpl'] ?? null) === '1'
            && ($ctrl['_ser'] ?? null) === $serial
            && is_string($tim) && ctype_digit($tim) && abs((int) $tim - $now) <= self::CLOCK_SKEW
            && is_string($exp) && ctype_digit($exp) && (int) $exp + self::CLOCK_SKEW >= $now
            && ($nonce === null || ($ctrl['_nonce'] ?? null) === $nonce);

        if (! $valid) {
            throw new DriverException(__('RNDC answer failed the replay check (check the clock).'), retryable: false);
        }
    }

    /**
     * @param  resource  $socket
     */
    private static function read($socket, int $length): string
    {
        $buffer = '';
        while (strlen($buffer) < $length) {
            $chunk = fread($socket, $length - strlen($buffer));
            if ($chunk === false || $chunk === '') {
                // named closes the connection on a bad key, skewed clock or wrong algorithm.
                throw new DriverException(__('RNDC connection closed by the server (check the key and the clock).'));
            }
            $buffer .= $chunk;
        }

        return $buffer;
    }

    private static function auth(string $signed, string $secret): string
    {
        $hmac = base64_encode(hash_hmac('sha256', $signed, $secret, true));

        return self::table(['_auth' => ['hsha' => chr(self::ALG_HMAC_SHA256).str_pad($hmac, 88, "\0")]]);
    }

    /**
     * @param  array<string, string|array<string, string>>  $entries
     */
    private static function table(array $entries): string
    {
        $out = '';
        foreach ($entries as $key => $value) {
            $encoded = is_array($value) ? self::table($value) : $value;
            $out .= chr(strlen($key)).$key.chr(is_array($value) ? self::TYPE_TABLE : self::TYPE_BINARY).pack('N', strlen($encoded)).$encoded;
        }

        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    private static function decode(string $bytes, int $offset, int $end): array
    {
        $table = [];
        while ($offset < $end) {
            $keyLength = ord($bytes[$offset]);
            $key = substr($bytes, $offset + 1, $keyLength);
            $offset += 1 + $keyLength;
            $type = ord($bytes[$offset] ?? "\0");
            $length = unpack('N', substr($bytes, $offset + 1, 4))[1] ?? 0;
            $offset += 5;
            $table[$key] = $type === self::TYPE_TABLE ? self::decode($bytes, $offset, $offset + $length) : substr($bytes, $offset, $length);
            $offset += $length;
        }

        return $table;
    }

    /**
     * Offset right after the entry that starts at $offset.
     */
    private static function skipEntry(string $bytes, int $offset): int
    {
        $offset += 1 + ord($bytes[$offset] ?? "\0");
        $length = unpack('N', substr($bytes, $offset + 1, 4) ?: "\0\0\0\0")[1] ?? 0;

        return $offset + 5 + (int) $length;
    }
}
