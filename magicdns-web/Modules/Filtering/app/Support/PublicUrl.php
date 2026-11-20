<?php

declare(strict_types=1);

namespace Modules\Filtering\Support;

use InvalidArgumentException;

/**
 * SSRF guard for server-side downloads: the URL's host must resolve only to public addresses.
 * The checked address is returned so the download can be pinned to it (no DNS rebinding in between).
 */
final class PublicUrl
{
    /**
     * @return array{host: string, port: int, ip: string} the address the request must use
     *
     * @throws InvalidArgumentException with a user-facing message
     */
    public static function resolve(string $url): array
    {
        $parts = parse_url($url);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new InvalidArgumentException(__('Only http and https URLs are allowed.'));
        }

        $ips = filter_var($host, FILTER_VALIDATE_IP) !== false ? [$host] : self::lookup($host);
        if ($ips === []) {
            throw new InvalidArgumentException(__('Could not resolve :host.', ['host' => $host]));
        }
        foreach ($ips as $ip) {
            if (! self::isPublic($ip)) {
                throw new InvalidArgumentException(__('Blocklist URLs must point to public addresses (:host resolves to :ip).', ['host' => $host, 'ip' => $ip]));
            }
        }

        return ['host' => $host, 'port' => (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80)), 'ip' => $ips[0]];
    }

    public static function isPublic(string $ip): bool
    {
        // ::ffff:a.b.c.d reaches the IPv4 address: judge that one.
        if (preg_match('/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i', $ip, $m) === 1) {
            $ip = $m[1];
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        // Ranges PHP's flags do not cover: CGNAT (100.64/10) and IPv6 unique-local / link-local / NAT64.
        $bin = (string) inet_pton($ip);
        if (strlen($bin) === 4) {
            return ! (ord($bin[0]) === 100 && (ord($bin[1]) & 0xC0) === 64);
        }

        $first = ord($bin[0]);
        $hex = bin2hex($bin);

        // Also refuse IPv6 forms that embed an IPv4 address (6to4 2002::/16, Teredo 2001::/32,
        // IPv4-compatible ::/96): they can reach internal IPv4 hosts through a relay or the local stack.
        return ($first & 0xFE) !== 0xFC
            && ! ($first === 0xFE && (ord($bin[1]) & 0xC0) === 0x80)
            && ! str_starts_with($hex, '0064ff9b')
            && ! str_starts_with($hex, '2002')
            && ! str_starts_with($hex, '20010000')
            && ! str_starts_with($hex, str_repeat('0', 24));
    }

    /**
     * @return list<string>
     */
    private static function lookup(string $host): array
    {
        $v4 = gethostbynamel($host) ?: [];
        $v6 = array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6');

        return array_map(strval(...), [...$v4, ...$v6]);
    }
}
