<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Illuminate\Support\Str;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Support\DriverException;
use NetDNS2\Data;
use NetDNS2\ENUM\RR\Code;
use NetDNS2\Exception as DnsException;
use NetDNS2\Packet\Request;
use NetDNS2\Packet\Response;
use NetDNS2\RR;
use NetDNS2\RR\SOA;
use NetDNS2\RR\TSIG as TsigRecord;
use NetDNS2\Updater;

/**
 * AXFR and RFC 2136 UPDATE signed with TSIG. net_dns2 builds and parses the messages; transport (TCP) and TSIG are
 * ours (see Tsig). Always TCP: zone transfers need it and UPDATE batches can exceed a UDP datagram.
 *
 * @phpstan-import-type Op from ZoneDiff
 */
final readonly class BindDns
{
    /**
     * @param  Tsig|null  $tsig  null = unsigned (AXFR of a server without TSIG, docs/16 C34/C37)
     */
    public function __construct(private string $server, private int $port, private ?Tsig $tsig, private int $timeout = 5) {}

    /**
     * @return list<RR>
     *
     * @throws DriverException
     */
    public function axfr(string $zone): array
    {
        try {
            Data::$compressed = [];
            $request = new Request(rtrim($zone, '.'), 'AXFR', 'IN');
            $request->header->rd = 0;
            $message = $request->get();
        } catch (DnsException $e) {
            throw new DriverException(__('Invalid AXFR request for :zone: :error', ['zone' => $zone, 'error' => $e->getMessage()]), retryable: false);
        }

        $answer = [];
        foreach ($this->exchange($message, $zone, axfr: true) as $response) {
            array_push($answer, ...$response->answer);
        }

        return array_values(array_filter($answer, fn (RR $rr): bool => ! $rr instanceof TsigRecord));
    }

    /**
     * One signed UPDATE with every operation of the plan (atomic on the server).
     *
     * @param  list<Op>  $ops
     *
     * @throws DriverException
     */
    public function update(string $zone, array $ops): void
    {
        if ($ops === []) {
            return;
        }

        try {
            $updater = new Updater(rtrim($zone, '.'));
            foreach ($ops as $op) {
                match ($op[0]) {
                    'delete_rrset' => $updater->deleteAny(rtrim((string) $op[1], '.'), (string) ($op[2] ?? '')),
                    'delete' => $updater->delete(RR::fromString((string) $op[1])),
                    'soa' => $op[1] instanceof ZoneDTO ? $updater->add(SoaUpdate::make($op[1]->name, $op[1]->soa['minimum'], $op[1]->soa)) : null,
                    default => $updater->add(RR::fromString((string) $op[1])),
                };
            }
            Data::$compressed = [];
            $message = $updater->packet()->get();
        } catch (DnsException $e) {
            throw new DriverException(__('Invalid UPDATE for :zone: :error', ['zone' => $zone, 'error' => Str::limit($e->getMessage(), 200)]), retryable: false);
        }

        $this->exchange($message, $zone);
    }

    /**
     * Sends the signed message and reads the answer (every message of a zone transfer, until the closing SOA).
     *
     * @return list<Response>
     *
     * @throws DriverException
     */
    private function exchange(string $message, string $zone, bool $axfr = false): array
    {
        [$signed, $mac] = $this->tsig?->sign($message) ?? [$message, ''];
        $errno = 0;
        $error = '';
        $socket = @stream_socket_client("tcp://{$this->server}:{$this->port}", $errno, $error, $this->timeout);
        if ($socket === false) {
            throw new DriverException(__('DNS connection failed: :error', ['error' => $error]));
        }
        stream_set_timeout($socket, $this->timeout);

        try {
            fwrite($socket, pack('n', strlen($signed)).$signed);
            $responses = [];
            $soas = 0;
            do {
                $raw = self::read($socket, (int) (unpack('n', self::read($socket, 2))[1] ?? 0));
                $rcode = ord($raw[3] ?? "\0") & 0x0F;
                if ($rcode !== 0) {
                    // Refusals (key policy, unknown zone) will not fix themselves; SERVFAIL may.
                    throw new DriverException(__('DNS :op of :zone failed: :rcode', [
                        'op' => $axfr ? 'AXFR' : 'UPDATE', 'zone' => $zone, 'rcode' => Code::tryFrom($rcode)?->label() ?? (string) $rcode,
                    ]), retryable: $rcode === 2);
                }
                if (substr($raw, 0, 2) !== substr($signed, 0, 2)) {
                    throw new DriverException(__('DNS answer does not match the request.'));
                }
                $mac = $this->tsig?->verify($raw, $mac, first: $responses === []) ?? '';
                $response = new Response($raw, strlen($raw));
                $responses[] = $response;
                $soas += count(array_filter($response->answer, fn (RR $rr): bool => $rr instanceof SOA));
            } while ($axfr && $soas < 2);
        } catch (DnsException $e) {
            throw new DriverException(__('Malformed DNS answer: :error', ['error' => Str::limit($e->getMessage(), 200)]));
        } finally {
            fclose($socket);
        }

        return $responses;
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
                throw new DriverException(__('DNS connection closed by the server.'));
            }
            $buffer .= $chunk;
        }

        return $buffer;
    }
}
