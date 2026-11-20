<?php

declare(strict_types=1);

namespace Modules\Drivers\Engines\Bind9;

use Closure;
use Modules\Drivers\Data\ImportedZoneDTO;
use Modules\Drivers\Data\ZoneDTO;
use Modules\Drivers\Engines\PowerDnsAuth\RrsetMapper;
use NetDNS2\Data;
use NetDNS2\RR;
use NetDNS2\RR\SOA;
use NetDNS2\RR\TXT;

/**
 * AXFR answer ↔ MagicDNS zone, reusing the RRset model of the PowerDNS mapper (same diff and import rules).
 * The plan is a list of RFC 2136 operations, applied by BindDns::update in one signed UPDATE:
 *   ['delete_rrset', name, type] | ['add', "name ttl IN TYPE rdata"] | ['delete', "name 0 IN TYPE rdata"] | ['soa', ZoneDTO].
 *
 * @phpstan-type Op array{0: string, 1: string|ZoneDTO, 2?: string}
 */
final class ZoneDiff
{
    /** Maintained by BIND itself (inline signing); never part of the diff. */
    private const array SERVER_OWNED = ['RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DNSKEY', 'CDS', 'CDNSKEY', 'TYPE65534'];

    /**
     * @param  list<RR>  $axfr
     * @return array{ops: list<Op>, changes: int}
     */
    public static function plan(ZoneDTO $zone, array $axfr): array
    {
        $current = self::rrsets($axfr);
        $desired = array_map(fn (array $s): array => $s['type'] === 'AAAA' ? [...$s, 'records' => array_map(self::ipv6(...), $s['records'])] : $s, RrsetMapper::desired($zone));
        $apex = strtolower($zone->name);
        $ops = [];
        $changes = RrsetMapper::diff($current, $desired);

        foreach ($changes as $change) {
            $name = (string) $change['name'];
            $type = (string) $change['type'];
            $isApexNs = $type === 'NS' && $name === $apex;

            if ($change['changetype'] === 'DELETE') {
                // RFC 2136 §3.4.2.3: SOA and apex NS RRsets cannot be deleted (the server ignores it).
                if ($type !== 'SOA' && ! $isApexNs) {
                    $ops[] = ['delete_rrset', $name, $type];
                }

                continue;
            }

            if ($type === 'SOA') {
                $ops[] = ['soa', $zone];

                continue;
            }

            /** @var list<array{content: string}> $records */
            $records = $change['records'];
            $adds = array_map(fn (array $r): array => ['add', "{$name} {$change['ttl']} IN {$type} {$r['content']}"], $records);

            if ($isApexNs) {
                // Adds first: deleting the last apex NS is ignored (§3.4.2.4).
                $keep = array_map(fn (array $r): string => strtolower($r['content']), $records);
                $gone = array_filter($current[$name.'|NS']['records'] ?? [], fn (string $c): bool => ! in_array(strtolower($c), $keep, true));
                array_push($ops, ...$adds, ...array_map(fn (string $c): array => ['delete', "{$name} 0 IN NS {$c}"], array_values($gone)));
            } else {
                array_push($ops, ['delete_rrset', $name, $type], ...$adds);
            }
        }

        return ['ops' => $ops, 'changes' => count($changes)];
    }

    /**
     * Zone file for a new dynamic zone (the whole zone, so BIND loads it with glue and the first UPDATE is empty).
     */
    public static function zoneFile(ZoneDTO $zone): string
    {
        $lines = ['; Managed by MagicDNS. Changes arrive by RFC 2136 UPDATE; do not edit by hand.', '$TTL '.$zone->soa['minimum']];
        foreach (RrsetMapper::desired($zone) as $set) {
            foreach ($set['records'] as $content) {
                $lines[] = "{$set['name']} {$set['ttl']} IN {$set['type']} {$content}";
            }
        }

        return implode("\n", $lines)."\n";
    }

    /**
     * @param  list<RR>  $axfr
     */
    public static function toImported(string $zoneName, array $axfr, bool $secondary): ImportedZoneDTO
    {
        $soa = array_values(array_filter($axfr, fn (RR $rr): bool => $rr instanceof SOA))[0] ?? null;
        $rrsets = array_map(fn (array $s): array => [...$s, 'records' => array_map(fn (string $c): array => ['content' => $c], $s['records'])], array_values(self::rrsets($axfr)));

        return RrsetMapper::toImported([
            'name' => strtolower(rtrim($zoneName, '.').'.'),
            'kind' => $secondary ? 'Slave' : 'Master',
            'serial' => $soa instanceof SOA ? $soa->serial : 0,
            'rrsets' => $rrsets,
        ]);
    }

    /**
     * AXFR RRs grouped by "name|TYPE" (presentation format; the trailing SOA of the transfer is deduplicated).
     *
     * @param  list<RR>  $axfr
     * @return array<string, array{name: string, type: string, ttl: int, records: list<string>}>
     */
    public static function rrsets(array $axfr): array
    {
        $sets = [];
        foreach ($axfr as $rr) {
            $type = $rr->type->label();
            if (in_array($type, self::SERVER_OWNED, true) || $type === 'TSIG') {
                continue;
            }

            $name = strtolower(self::ascii(rtrim((string) $rr->name, '.').'.'));
            $key = $name.'|'.$type;
            $content = self::rdata($rr);
            $sets[$key] ??= ['name' => $name, 'type' => $type, 'ttl' => $rr->ttl, 'records' => []];
            if (! in_array($content, $sets[$key]['records'], true)) {
                $sets[$key]['records'][] = $content;
            }
        }

        return $sets;
    }

    /**
     * RDATA in presentation format. TXT is rebuilt from the raw strings: net_dns2 neither escapes `\` when printing
     * nor leaves `xn--` text alone (Data::value() turns punycode into Unicode when ext-intl is loaded).
     */
    private static function rdata(RR $rr): string
    {
        if ($rr instanceof TXT) {
            $raw = Closure::bind(fn (Data $d): string => (string) $d->m_value, null, Data::class);

            return RrsetMapper::quoteTxt(implode('', array_map(fn (Data $t): string => $raw($t), $rr->text)));
        }

        $rdata = self::ascii((string) preg_replace('/^\S+\s+\d+\s+\S+\s+\S+\s?/', '', (string) $rr));

        return $rr->type->label() === 'AAAA' ? self::ipv6($rdata) : $rdata;
    }

    /**
     * Back to punycode (MagicDNS stores IDNs in ASCII; net_dns2 prints them in Unicode with ext-intl).
     */
    private static function ascii(string $value): string
    {
        if (preg_match('/[^\x00-\x7F]/', $value) !== 1) {
            return $value;
        }

        return implode(' ', array_map(
            fn (string $token): string => preg_match('/[^\x00-\x7F]/', $token) === 1 ? (idn_to_ascii($token, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $token) : $token,
            explode(' ', $value),
        ));
    }

    /**
     * Compressed form (net_dns2 prints `2001:db8:0:0:0:0:0:10`).
     */
    private static function ipv6(string $address): string
    {
        $packed = @inet_pton($address);

        return $packed === false ? $address : (string) inet_ntop($packed);
    }
}
