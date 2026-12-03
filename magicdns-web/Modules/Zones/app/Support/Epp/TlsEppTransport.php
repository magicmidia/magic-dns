<?php

declare(strict_types=1);

namespace Modules\Zones\Support\Epp;

/**
 * EPP over TLS (RFC 5734): every frame is a 4-byte total length (header included) followed by the XML.
 */
final class TlsEppTransport implements EppTransport
{
    /** Responses larger than this are refused (a DS update answer is a few KB). */
    private const int MAX_FRAME = 1_048_576;

    /** @var resource */
    private $socket;

    private string $greeting;

    public function __construct(string $host, int $port, int $timeout = 15, bool $verifyPeer = true)
    {
        $context = stream_context_create(['ssl' => ['verify_peer' => $verifyPeer, 'verify_peer_name' => $verifyPeer, 'SNI_enabled' => true, 'peer_name' => $host]]);
        $errno = 0;
        $error = '';
        $socket = @stream_socket_client("tls://{$host}:{$port}", $errno, $error, $timeout, STREAM_CLIENT_CONNECT, $context);
        if ($socket === false) {
            throw new EppException(__('EPP connection to :host failed: :error', ['host' => $host, 'error' => $error]));
        }
        stream_set_timeout($socket, $timeout);
        $this->socket = $socket;
        $this->greeting = $this->read();
    }

    public function greeting(): string
    {
        return $this->greeting;
    }

    public function exchange(string $xml): string
    {
        if (fwrite($this->socket, pack('N', strlen($xml) + 4).$xml) === false) {
            throw new EppException(__('EPP write failed.'));
        }

        return $this->read();
    }

    public function close(): void
    {
        @fclose($this->socket);
    }

    private function read(): string
    {
        $length = (int) (unpack('N', $this->bytes(4))[1] ?? 0) - 4;
        if ($length <= 0 || $length > self::MAX_FRAME) {
            throw new EppException(__('Invalid EPP frame.'));
        }

        return $this->bytes($length);
    }

    private function bytes(int $length): string
    {
        $buffer = '';
        while (strlen($buffer) < $length) {
            $chunk = fread($this->socket, $length - strlen($buffer));
            if ($chunk === false || $chunk === '') {
                throw new EppException(__('EPP connection closed by the server.'));
            }
            $buffer .= $chunk;
        }

        return $buffer;
    }
}
