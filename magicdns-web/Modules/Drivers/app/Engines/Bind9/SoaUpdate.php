<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use NetDNS2\Data;
use NetDNS2\Data\Domain;
use NetDNS2\ENUM\RR\Classes;
use NetDNS2\ENUM\RR\Type;
use NetDNS2\Packet;
use NetDNS2\RR\RR_NULL;

/**
 * SOA for an RFC 2136 UPDATE with hand-encoded RDATA: net_dns2 2.0.8 keeps the `\` of an escaped dot when it encodes
 * the RNAME (`host.master@x` → label `host\.master`), so the RNAME local part goes as one raw label here.
 */
final class SoaUpdate extends RR_NULL
{
    private string $wire = '';

    /**
     * Skips RR::__construct, which derives the type from the class name.
     */
    public function __construct() {}

    /**
     * @param  array{primary_ns: string, admin_email: string, serial: int, refresh: int, retry: int, expire: int, minimum: int}  $soa
     */
    public static function make(string $zone, int $ttl, array $soa): self
    {
        [$local, $domain] = array_pad(explode('@', $soa['admin_email'], 2), 2, 'localhost');

        $rr = new self;
        $rr->name = new Domain(Data::DATA_TYPE_RFC1035, rtrim(strtolower($zone), '.'));
        $rr->type = Type::set('SOA');
        $rr->class = Classes::set('IN');
        $rr->ttl = $ttl;
        $rr->wire = self::labels(explode('.', rtrim(strtolower($soa['primary_ns']), '.')))
            .self::labels([$local, ...explode('.', rtrim(strtolower($domain), '.'))])
            .pack('N5', $soa['serial'], $soa['refresh'], $soa['retry'], $soa['expire'], $soa['minimum']);

        return $rr;
    }

    public function wire(): string
    {
        return $this->wire;
    }

    protected function rrGet(Packet &$_packet): string
    {
        $_packet->offset += strlen($this->wire);

        return $this->wire;
    }

    /**
     * @param  list<string>  $labels
     */
    private static function labels(array $labels): string
    {
        $out = '';
        foreach ($labels as $label) {
            if ($label !== '') {
                $out .= chr(strlen($label)).$label;
            }
        }

        return $out."\0";
    }
}
